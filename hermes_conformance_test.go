package shermes

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
)

func TestSkillRegistration(t *testing.T) {
	agent := NewHermesAgent("hermes-guest-001", AuthWorker)

	// 1. Safe skill registration (AuthWorker skill on AuthWorker agent)
	safeSkill := &HermesSkill{
		Name:             "rust-compiler-stub",
		ID:               "skill-990-rcs",
		RequiredAuth:     AuthWorker,
		ActionSequence:   []string{"call rustc tool run"},
		LatencyBudgetMs:  100,
		FailureTolerance: 3,
	}

	err := agent.RegisterSkill(safeSkill)
	if err != nil {
		t.Fatalf("Expected safe registration to pass, got error: %v", err)
	}

	// 2. Unsafe escalation skill registration (AuthManager skill on AuthWorker agent)
	escalatedSkill := &HermesSkill{
		Name:             "admin-fs-flush",
		ID:               "skill-991-aff",
		RequiredAuth:     AuthManager,
		ActionSequence:   []string{"call fs purge"},
		LatencyBudgetMs:  50,
		FailureTolerance: 0,
	}

	err = agent.RegisterSkill(escalatedSkill)
	if err == nil {
		t.Error("Expected registration of escalated skill to fail due to monotonic auth check, but it passed!")
	}
}

func TestSkillExecutionAndEvolution(t *testing.T) {
	agent := NewHermesAgent("hermes-sov-009", AuthSovereign)

	skill := &HermesSkill{
		Name:             "optimize-build-manifest",
		ID:               "skill-build-opt",
		RequiredAuth:     AuthManager,
		ActionSequence:   []string{"call bazel scan", "call cargo check"},
		LatencyBudgetMs:  200,
		FailureTolerance: 1,
	}

	err := agent.RegisterSkill(skill)
	if err != nil {
		t.Fatalf("Failed to register skill: %v", err)
	}

	// 1. Run first execution and check optimization/evolution increment
	buf, err := agent.ExecuteSkill("optimize-build-manifest", "C:/aCogSpaceSeed/00FLOW/sForge")
	if err != nil {
		t.Fatalf("Execution failed: %v", err)
	}

	if skill.ImprovedCount != 1 {
		t.Errorf("Expected ImprovedCount to be 1, got %d", skill.ImprovedCount)
	}

	// 2. Validate SACP Proxy output slots
	if len(buf) < PayloadOffset {
		t.Fatalf("Malformed SACP frame output of length %d", len(buf))
	}

	uuid := string(bytes.Trim(buf[UUIDOffset:UUIDOffset+SlotSize], "\x00"))
	if uuid != "hermes-sov-009" {
		t.Errorf("Expected SACP UUID 'hermes-sov-009', got %q", uuid)
	}

	origAuth := AuthorityLevel(buf[OrigAuthOffset])
	if origAuth != AuthSovereign {
		t.Errorf("Expected SACP OrigAuth AuthSovereign, got %s", origAuth)
	}

	currAuth := AuthorityLevel(buf[CurrAuthOffset])
	if currAuth != AuthManager {
		t.Errorf("Expected SACP CurrAuth AuthManager, got %s", currAuth)
	}

	payload := string(bytes.Trim(buf[PayloadOffset:], "\x00"))
	expectedPayload := "SUCCESS: Executed optimize-build-manifest (Optimization 1)"
	if payload != expectedPayload {
		t.Errorf("Expected SACP payload %q, got %q", expectedPayload, payload)
	}

	// 3. Run second execution to assert persistent cognitive progress
	_, err = agent.ExecuteSkill("optimize-build-manifest", "C:/aCogSpaceSeed/00FLOW/sForge")
	if err != nil {
		t.Fatalf("Second execution failed: %v", err)
	}

	if skill.ImprovedCount != 2 {
		t.Errorf("Expected ImprovedCount to be 2, got %d", skill.ImprovedCount)
	}
}

func generateTLSConfig() *tls.Config {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			Organization: []string{"Sovereign Fleet"},
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour),
		KeyUsage:  x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		panic(err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		NextProtos:   []string{"sacp"},
	}
}

func TestQUICTelemetryServerTraffic(t *testing.T) {
	tlsConf := generateTLSConfig()

	// 1. Launch a local mock QUIC server
	listener, err := quic.ListenAddr("127.0.0.1:0", tlsConf, nil)
	if err != nil {
		t.Fatalf("Failed to start mock QUIC server: %v", err)
	}
	defer listener.Close()

	serverAddr := listener.Addr().String()

	errChan := make(chan error, 1)
	receivedDataChan := make(chan []byte, 1)

	go func() {
		defer close(errChan)
		defer close(receivedDataChan)

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		conn, err := listener.Accept(ctx)
		if err != nil {
			errChan <- fmt.Errorf("accept conn failed: %w", err)
			return
		}
		defer conn.CloseWithError(0, "")

		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			errChan <- fmt.Errorf("accept stream failed: %w", err)
			return
		}
		defer stream.Close()

		buf := make([]byte, 1024)
		n, err := stream.Read(buf)
		if err != nil {
			errChan <- fmt.Errorf("read failed: %w", err)
			return
		}

		receivedDataChan <- buf[:n]
	}()

	// 2. Initialize the Hermes Agent and dial the mock server
	agent := NewHermesAgent("hermes-quic-002", AuthWorker)
	
	// Register a skill so we can execute it
	skill := &HermesSkill{
		Name:             "rust-compiler-stub",
		ID:               "skill-990-rcs",
		RequiredAuth:     AuthWorker,
		ActionSequence:   []string{"call rustc tool run"},
		LatencyBudgetMs:  100,
		FailureTolerance: 3,
	}
	if err := agent.RegisterSkill(skill); err != nil {
		t.Fatalf("RegisterSkill failed: %v", err)
	}

	err = agent.DialTelemetryServer(serverAddr)
	if err != nil {
		t.Fatalf("DialTelemetryServer failed: %v", err)
	}
	defer agent.Close()

	// 3. Execute the skill to trigger the automated telemetry dispatcher
	_, err = agent.ExecuteSkill("rust-compiler-stub", "opt-test")
	if err != nil {
		t.Fatalf("ExecuteSkill failed: %v", err)
	}

	// 4. Await and verify received SACP frame on the server side
	select {
	case err := <-errChan:
		if err != nil {
			t.Fatalf("Server side error: %v", err)
		}
	case data := <-receivedDataChan:
		if len(data) < PayloadOffset {
			t.Fatalf("Expected SACP frame of at least %d bytes, got %d", PayloadOffset, len(data))
		}
		
		uuid := string(bytes.Trim(data[UUIDOffset:UUIDOffset+SlotSize], "\x00"))
		if uuid != "hermes-quic-002" {
			t.Errorf("Expected UUID 'hermes-quic-002', got %q", uuid)
		}

		origAuth := AuthorityLevel(data[OrigAuthOffset])
		if origAuth != AuthWorker {
			t.Errorf("Expected OrigAuth AuthWorker, got %s", origAuth)
		}

		currAuth := AuthorityLevel(data[CurrAuthOffset])
		if currAuth != AuthWorker {
			t.Errorf("Expected CurrAuth AuthWorker, got %s", currAuth)
		}

		payload := string(bytes.Trim(data[PayloadOffset:], "\x00"))
		expectedPayload := "SUCCESS: Executed rust-compiler-stub (Optimization 1)"
		if payload != expectedPayload {
			t.Errorf("Expected SACP payload %q, got %q", expectedPayload, payload)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Timeout waiting for telemetry server to receive data")
	}
}

func TestTrajectoryTurnProtectionBasic(t *testing.T) {
	config := CompressionConfig{
		ProtectLastNTurns:   4,
		ProtectFirstSystem:  true,
		ProtectFirstHuman:   true,
	}
	tc := NewTrajectoryCompressor(config)

	trajectory := []TrajectoryTurn{
		{From: "system", Value: "You are an agent."},
		{From: "human", Value: "Do something."},
		{From: "gpt", Value: "I will use a tool."},
		{From: "tool", Value: "Tool result."},
		{From: "gpt", Value: "More work."},
		{From: "tool", Value: "Another result."},
		{From: "gpt", Value: "Work continues."},
		{From: "tool", Value: "Result 3."},
		{From: "gpt", Value: "Done."},
		{From: "human", Value: "Thanks."},
	}

	protected, start, end := tc.FindProtectedIndices(trajectory)

	// First occurrences of each unique role should be protected:
	// system (0), human (1), gpt (2), tool (3)
	for _, idx := range []int{0, 1, 2, 3} {
		if !protected[idx] {
			t.Errorf("Expected index %d (first occurrence) to be protected", idx)
		}
	}

	// Last 4 turns (6, 7, 8, 9) should be protected
	for _, idx := range []int{6, 7, 8, 9} {
		if !protected[idx] {
			t.Errorf("Expected index %d (last N turns) to be protected", idx)
		}
	}

	// Compressible region must cover non-protected indices between head and tail
	if start != 4 {
		t.Errorf("Expected start index of compressible region to be 4, got %d", start)
	}
	if end != 6 {
		t.Errorf("Expected end index of compressible region to be 6, got %d", end)
	}
}

func TestTrajectoryTurnProtectionShort(t *testing.T) {
	config := CompressionConfig{
		ProtectLastNTurns:   4,
		ProtectFirstSystem:  true,
		ProtectFirstHuman:   true,
	}
	tc := NewTrajectoryCompressor(config)

	// Short trajectory where everything is protected
	trajectory := []TrajectoryTurn{
		{From: "system", Value: "sys"},
		{From: "human", Value: "hi"},
		{From: "gpt", Value: "hello"},
	}

	protected, start, end := tc.FindProtectedIndices(trajectory)

	if len(protected) != 3 {
		t.Errorf("Expected all 3 turns to be protected, got %d", len(protected))
	}
	if start != 0 || end != 0 {
		t.Errorf("Expected no compressible region (start=0, end=0), got start=%d, end=%d", start, end)
	}
}

func TestTrajectoryTurnProtectionDisableSystem(t *testing.T) {
	config := CompressionConfig{
		ProtectLastNTurns:   0, // no tail protection
		ProtectFirstSystem:  false, // disable system turn protection
		ProtectFirstHuman:   true,
	}
	tc := NewTrajectoryCompressor(config)

	trajectory := []TrajectoryTurn{
		{From: "system", Value: "sys"},
		{From: "human", Value: "q"},
		{From: "gpt", Value: "a"},
		{From: "tool", Value: "r"},
		{From: "gpt", Value: "b"},
		{From: "tool", Value: "r2"},
		{From: "gpt", Value: "c"},
		{From: "tool", Value: "r3"},
	}

	protected, _, _ := tc.FindProtectedIndices(trajectory)

	if protected[0] {
		t.Error("Expected index 0 (system turn) to NOT be protected when ProtectFirstSystem is false")
	}
	if !protected[1] {
		t.Error("Expected index 1 (human turn) to be protected")
	}
}

func TestAetherEvolverGeneticLoop(t *testing.T) {
	config := EvolverConfig{
		PopulationSize: 6,
		MutationRate:   0.2,
		CrossoverRate:  0.8,
		TournamentSize: 2,
	}

	evolver := NewAetherEvolver(config)

	// 1. Setup base genes
	baseGenes := map[string]CognitiveGene{
		"prompt_prefix":      {Name: "prompt_prefix", Value: "Be precise."},
		"latency_budget_ms": {Name: "latency_budget_ms", Value: "100"},
	}

	// 2. Initialize population
	evolver.InitializePopulation(baseGenes)
	if len(evolver.Population) != 6 {
		t.Errorf("Expected population of 6, got %d", len(evolver.Population))
	}

	// 3. Record telemetry to simulate differential performance (simulating a tournament selection)
	for i, cand := range evolver.Population {
		// Even candidates succeed fast, odd candidates succeed slow or fail
		if i%2 == 0 {
			cand.RecordTelemetry(true, 10)  // high fitness
		} else {
			cand.RecordTelemetry(false, 150) // low fitness
		}
	}

	// 4. Assert Tournament selection favors higher fitness
	favoredCount := 0
	for i := 0; i < 20; i++ {
		selected := evolver.TournamentSelect()
		if selected.FitnessScore > 1.0 {
			favoredCount++
		}
	}
	if favoredCount < 10 {
		t.Errorf("Expected tournament selection to favor fit candidates, got favoredCount=%d", favoredCount)
	}

	// 5. Run evolution cycle and assert population size remains stable
	evolver.EvolvePool()
	if len(evolver.Population) != 6 {
		t.Errorf("Expected evolved population of 6, got %d", len(evolver.Population))
	}

	// 6. Verify Elitism (top candidates survive into next generation)
	hasElites := false
	for _, cand := range evolver.Population {
		if cand.ID == "cand-elite-0" || cand.ID == "cand-elite-1" {
			hasElites = true
			break
		}
	}
	if !hasElites {
		t.Error("Expected elite candidates to survive in evolved pool")
	}
}


