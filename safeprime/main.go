package main

import (
	crand "crypto/rand"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"
)

const (
	securityPara = 100
	bitlength    = 256
	round        = 100
)

var (
	closedChanOnce sync.Once
	closedChan     chan struct{}
)

// MaybeReadByte reads a single byte from r with ~50% probability. This is used
// to ensure that callers do not depend on non-guaranteed behaviour, e.g.
// assuming that rsa.GenerateKey is deterministic w.r.t. a given random stream.
//
// This does not affect tests that pass a stream of fixed bytes as the random
// source (e.g. a zeroReader).
func MaybeReadByte(r io.Reader) {
	closedChanOnce.Do(func() {
		closedChan = make(chan struct{})
		close(closedChan)
	})

	select {
	case <-closedChan:
		return
	case <-closedChan:
		var buf [1]byte
		r.Read(buf[:])
	}
}

var (
	big0   = big.NewInt(0)
	big1   = big.NewInt(1)
	big2   = big.NewInt(2)
	big3   = big.NewInt(3)
	big5   = big.NewInt(5)
	big7   = big.NewInt(7)
	big11  = big.NewInt(11)
	big13  = big.NewInt(13)
	big17  = big.NewInt(17)
	big19  = big.NewInt(19)
	big23  = big.NewInt(23)
	big29  = big.NewInt(29)
	big31  = big.NewInt(31)
	big37  = big.NewInt(37)
	big41  = big.NewInt(41)
	big43  = big.NewInt(43)
	big47  = big.NewInt(47)
	big53  = big.NewInt(53)
	big59  = big.NewInt(59)
	big61  = big.NewInt(61)
	big67  = big.NewInt(67)
	big71  = big.NewInt(71)
	big73  = big.NewInt(73)
	big79  = big.NewInt(79)
	big83  = big.NewInt(83)
	big89  = big.NewInt(89)
	big97  = big.NewInt(97)
	big101 = big.NewInt(101)
)

func safePrimeSieve(input *big.Int) bool {
	if !isRemainderGood(input, big3) {
		return false
	}
	if !isRemainderGood(input, big5) {
		return false
	}
	if !isRemainderGood(input, big7) {
		return false
	}
	if !isRemainderGood(input, big11) {
		return false
	}
	if !isRemainderGood(input, big13) {
		return false
	}
	if !isRemainderGood(input, big17) {
		return false
	}
	if !isRemainderGood(input, big19) {
		return false
	}
	if !isRemainderGood(input, big23) {
		return false
	}
	if !isRemainderGood(input, big29) {
		return false
	}
	if !isRemainderGood(input, big31) {
		return false
	}
	if !isRemainderGood(input, big37) {
		return false
	}
	if !isRemainderGood(input, big41) {
		return false
	}
	if !isRemainderGood(input, big43) {
		return false
	}
	if !isRemainderGood(input, big47) {
		return false
	}
	if !isRemainderGood(input, big53) {
		return false
	}
	if !isRemainderGood(input, big59) {
		return false
	}
	if !isRemainderGood(input, big61) {
		return false
	}
	if !isRemainderGood(input, big67) {
		return false
	}
	if !isRemainderGood(input, big71) {
		return false
	}
	if !isRemainderGood(input, big73) {
		return false
	}
	if !isRemainderGood(input, big79) {
		return false
	}
	if !isRemainderGood(input, big83) {
		return false
	}
	if !isRemainderGood(input, big89) {
		return false
	}
	if !isRemainderGood(input, big97) {
		return false
	}
	if !isRemainderGood(input, big101) {
		return false
	}
	return true
}

func getPrime(rand io.Reader, bits int) (*big.Int, error) {
	MaybeReadByte(rand)

	b := uint(bits % 8)
	if b == 0 {
		b = 8
	}

	bytes := make([]byte, (bits+7)/8)
	p := new(big.Int)

	for {
		if _, err := io.ReadFull(rand, bytes); err != nil {
			return nil, err
		}

		// Clear bits in the first byte to make sure the candidate has a size <= bits.
		bytes[0] &= uint8(int(1<<b) - 1)
		// Don't let the value be too small, i.e, set the most significant two bits.
		// Setting the top two bits, rather than just the top bit,
		// means that when two of these values are multiplied together,
		// the result isn't ever one bit short.
		if b >= 2 {
			bytes[0] |= 3 << (b - 2)
		} else {
			// Here b==1, because b cannot be zero.
			bytes[0] |= 1
			if len(bytes) > 1 {
				bytes[1] |= 0x80
			}
		}
		// Make the value odd since an even number this large certainly isn't prime.
		bytes[len(bytes)-1] |= 1

		p.SetBytes(bytes)
		if p.ProbablyPrime(securityPara / 2) {
			return p, nil
		}
	}
}

// implementing "Safe Prime Generation with a Combined Sieve" by Michael J. Wiener
func getSafePrime(rand io.Reader, bits int) (*big.Int, error) {
	MaybeReadByte(rand)

	b := uint(bits % 8)
	if b == 0 {
		b = 8
	}

	bytes := make([]byte, (bits+7)/8)
	p := new(big.Int)

	for {
		if _, err := io.ReadFull(rand, bytes); err != nil {
			return nil, err
		}

		// Clear bits in the first byte to make sure the candidate has a size <= bits.
		bytes[0] &= uint8(int(1<<b) - 1)
		// Don't let the value be too small, i.e, set the most significant two bits.
		// Setting the top two bits, rather than just the top bit,
		// means that when two of these values are multiplied together,
		// the result isn't ever one bit short.
		if b >= 2 {
			bytes[0] |= 3 << (b - 2)
		} else {
			// Here b==1, because b cannot be zero.
			bytes[0] |= 1
			if len(bytes) > 1 {
				bytes[1] |= 0x80
			}
		}
		// Make the value odd since an even number this large certainly isn't prime.
		bytes[len(bytes)-1] |= 1

		p.SetBytes(bytes)
		flag := safePrimeSieve(p)
		if !flag {
			continue
		}
		if p.ProbablyPrime(securityPara / 2) {
			var q big.Int //q=2p+1
			q.Lsh(p, 1)
			q.Add(&q, big1)
			flag := q.ProbablyPrime(securityPara / 2)
			if !flag {
				continue
			} else {
				//fmt.Println("Found one safe prime = ", ranNum.String())
				return &q, nil
			}
		}
	}
}

func isRemainderGood(input, modulo *big.Int) bool {
	var remainder, cmp big.Int
	cmp.Sub(modulo, big1)
	cmp.Rsh(&cmp, 1)
	remainder.Mod(input, modulo)
	if remainder.Cmp(big0) == 0 {
		return false
	}
	if remainder.Cmp(&cmp) == 0 {
		return false
	}
	return true
}

func main() {
	println("Test")
	startingTime := time.Now().UTC()
	for i := 0; i < round; i++ {
		_, _ = getSafePrime(crand.Reader, bitlength)
	}
	duration := time.Now().UTC().Sub(startingTime)
	fmt.Printf("Generating %d safe prime with %d bits of security Takes [%.4f] Seconds \n", round, securityPara, duration.Seconds())
	startingTime = time.Now().UTC()
	for i := 0; i < round; i++ {
		_, _ = getPrime(crand.Reader, bitlength)
	}
	duration = time.Now().UTC().Sub(startingTime)
	fmt.Printf("Generating %d random prime with %d bits of security Takes [%.4f] Seconds \n", round, securityPara, duration.Seconds())
}
