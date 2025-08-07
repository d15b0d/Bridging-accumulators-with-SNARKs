package proof

import (
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/jiajunxin/rsa_accumulator/accumulator"
)

func BenchmarkRPProver_Prove(b *testing.B) {
	setup := *accumulator.TrustedSetup()
	h, _ := rand.Prime(rand.Reader, setup.N.BitLen())
	pp := NewPublicParameters(setup.N, setup.G, h)
	xLmt := big.NewInt(1)
	xLmt.Lsh(xLmt, 63)
	//r, _ := rand.Int(rand.Reader, xLmt)
	r := big.NewInt(1123123123)
	x, _ := rand.Int(rand.Reader, xLmt)
	prover := NewRPProver(pp, r, big.NewInt(1), xLmt)
	verifier := NewRPVerifier(pp, big.NewInt(1), xLmt)
	proof, _ := prover.Prove(x)
	if !verifier.Verify(proof) {
		panic("no")
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, err := prover.Prove(x)
		if err != nil {
			return
		}
	}
}
