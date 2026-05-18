package shermes

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"sort"
)

// CognitiveGene represents a tunable prompt component or parameter
type CognitiveGene struct {
	Name  string
	Value string
}

// CandidateSolution represents an individual prompt/parameter candidate in the evolution pool
type CandidateSolution struct {
	ID           string
	Genes        map[string]CognitiveGene
	SuccessCount int
	RunCount     int
	TotalTimeMs  int
	FitnessScore float64
}

// EvolverConfig holds the parameters for the genetic algorithm
type EvolverConfig struct {
	PopulationSize int
	MutationRate   float64
	CrossoverRate  float64
	TournamentSize int
}

// AetherEvolver orchestrates the clean-room genetic prompt/skill self-evolution loop
type AetherEvolver struct {
	Config     EvolverConfig
	Population []*CandidateSolution
}

func NewAetherEvolver(config EvolverConfig) *AetherEvolver {
	if config.PopulationSize <= 0 {
		config.PopulationSize = 10
	}
	if config.TournamentSize <= 0 {
		config.TournamentSize = 3
	}
	return &AetherEvolver{
		Config:     config,
		Population: make([]*CandidateSolution, 0, config.PopulationSize),
	}
}

// InitializePopulation sets up initial candidate prompts/parameters
func (ae *AetherEvolver) InitializePopulation(baseGenes map[string]CognitiveGene) {
	ae.Population = ae.Population[:0]
	for i := 0; i < ae.Config.PopulationSize; i++ {
		candidate := &CandidateSolution{
			ID:    fmt.Sprintf("cand-%d", i),
			Genes: make(map[string]CognitiveGene),
		}
		for k, v := range baseGenes {
			candidate.Genes[k] = v
		}
		// Introduce initial variation
		ae.Mutate(candidate)
		ae.Population = append(ae.Population, candidate)
	}
}

// RecordTelemetry updates performance metrics for a candidate solution after a live execution run
func (c *CandidateSolution) RecordTelemetry(success bool, durationMs int) {
	c.RunCount++
	if success {
		c.SuccessCount++
	}
	c.TotalTimeMs += durationMs

	// Calculate Fitness Score: high success rate and low latency yield high fitness
	successRate := float64(c.SuccessCount) / float64(c.RunCount)
	avgTime := float64(c.TotalTimeMs) / float64(c.RunCount)

	// Invariant: avoid division by zero
	if avgTime <= 0 {
		avgTime = 1
	}

	// Reward success, penalize higher latency
	c.FitnessScore = (successRate * 1000.0) / (avgTime * 0.1)
}

// TournamentSelect picks the best candidate from a random slice of the population
func (ae *AetherEvolver) TournamentSelect() *CandidateSolution {
	n := len(ae.Population)
	if n == 0 {
		return nil
	}

	best := ae.getRandomCandidate()
	for i := 1; i < ae.Config.TournamentSize; i++ {
		cand := ae.getRandomCandidate()
		if cand.FitnessScore > best.FitnessScore {
			best = cand
		}
	}
	return best
}

func (ae *AetherEvolver) getRandomCandidate() *CandidateSolution {
	n := len(ae.Population)
	idxBig, _ := rand.Int(rand.Reader, big.NewInt(int64(n)))
	return ae.Population[idxBig.Int64()]
}

// Crossover combines two parent solutions to produce a child solution
func (ae *AetherEvolver) Crossover(parentA, parentB *CandidateSolution, childID string) *CandidateSolution {
	child := &CandidateSolution{
		ID:    childID,
		Genes: make(map[string]CognitiveGene),
	}

	for k, geneA := range parentA.Genes {
		geneB, ok := parentB.Genes[k]
		if !ok {
			child.Genes[k] = geneA
			continue
		}

		// Randomly select gene from Parent A or Parent B
		randVal, _ := rand.Int(rand.Reader, big.NewInt(100))
		if randVal.Int64() < 50 {
			child.Genes[k] = geneA
		} else {
			child.Genes[k] = geneB
		}
	}
	return child
}

// Mutate randomly introduces variation in candidate genes
func (ae *AetherEvolver) Mutate(c *CandidateSolution) {
	for k, gene := range c.Genes {
		randVal, _ := rand.Int(rand.Reader, big.NewInt(100))
		if float64(randVal.Int64())/100.0 < ae.Config.MutationRate {
			// Perform micro-mutations on parameters
			switch k {
			case "prompt_prefix":
				mutations := []string{"Be extremely precise.", "Optimize for speed.", "Ensure monotonic decay.", "Verify SACP compliance."}
				idx, _ := rand.Int(rand.Reader, big.NewInt(int64(len(mutations))))
				gene.Value = mutations[idx.Int64()]
			case "latency_budget_ms":
				// Mutate budget within a reasonable bounds
				gene.Value = "150"
			}
			c.Genes[k] = gene
		}
	}
}

// EvolvePool executes the tournament selection, crossover, and mutation cycle to create the next generation of skills
func (ae *AetherEvolver) EvolvePool() {
	sort.Slice(ae.Population, func(i, j int) bool {
		return ae.Population[i].FitnessScore > ae.Population[j].FitnessScore
	})

	nextGen := make([]*CandidateSolution, 0, ae.Config.PopulationSize)

	// 1. Elitism: Keep top 2 solutions unchanged
	for i := 0; i < 2 && i < len(ae.Population); i++ {
		elite := &CandidateSolution{
			ID:           fmt.Sprintf("cand-elite-%d", i),
			Genes:        make(map[string]CognitiveGene),
			FitnessScore: ae.Population[i].FitnessScore,
			SuccessCount: ae.Population[i].SuccessCount,
			RunCount:     ae.Population[i].RunCount,
			TotalTimeMs:  ae.Population[i].TotalTimeMs,
		}
		for k, v := range ae.Population[i].Genes {
			elite.Genes[k] = v
		}
		nextGen = append(nextGen, elite)
	}

	// 2. Breed remaining slots
	for len(nextGen) < ae.Config.PopulationSize {
		parentA := ae.TournamentSelect()
		parentB := ae.TournamentSelect()

		var child *CandidateSolution
		randVal, _ := rand.Int(rand.Reader, big.NewInt(100))
		if float64(randVal.Int64())/100.0 < ae.Config.CrossoverRate {
			child = ae.Crossover(parentA, parentB, fmt.Sprintf("cand-gen-%d", len(nextGen)))
		} else {
			// Clone Parent A
			child = &CandidateSolution{
				ID:    fmt.Sprintf("cand-gen-%d", len(nextGen)),
				Genes: make(map[string]CognitiveGene),
			}
			for k, v := range parentA.Genes {
				child.Genes[k] = v
			}
		}

		ae.Mutate(child)
		nextGen = append(nextGen, child)
	}

	ae.Population = nextGen
}
