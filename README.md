# Bridging-accumulators-with-SNARKs

This repository contains the experiments for our "Bridging-accumulators-with-SNARKs" paper. As discussed in the paper, this repository contains the following experiments:
1. Harisa + CP-Groth16: implemented using libsnark and Poseidon hash, based on the implementation provided in the Harisa paper; 
2. Brass + Groth16: implemented using libsnark, leveraging the Harisa codebase; 
3. Brass + Plonky2: implemented using Plonky2~\cite{Plonky2} with the Poseidon hash; 
4. Brass + Groth16: re-implemented using the highly optimized gnark~\cite{gnark} with Poseidon hash; 
5. Harisa + Plonky2: implemented using Plonky2 with Poseidon hash, optimized for compatibility with Plonky2; 
6. MerkleSwap: a Merkle tree solution, instantiated with the hash-friendly SNARK Plonky2, and Poseidon hash. 
7. Generating a random prime and a random safe prime

The code for Experiment 1 and 2 locates in folder libsnark-lego.
The commands for running Experiment 1 and 2:

```bash
cd libsnark-lego
mkdir build && cd build
cmake ..   -DCMAKE_C_COMPILER=gcc-11   -DCMAKE_CXX_COMPILER=g++-11
make -j$(nproc) bench_setmem_lego
cd libsnark/jsnark_lego_interface
./bench_setmem_lego mswap
```

The code for Experiment 3 locates in folder plonky2-multiswap.
The commands for running Experiment 3:
```bash
cd plonky2-multiswap
cargo build
cargo run
```

The code for Experiment 4 locates in folder rsa_accumulator.
The commands for running Experiment 4:
```bash
cd rsa_accumulator
go build
./main
```

The code for Experiment 5 locates in folder plonky2-multiswap-cp.
The commands for running Experiment 5:
```bash
cd plonky2-multiswap-cp
cargo build
cargo run
```

The code for Experiment 6 locates in folder plonky2-merkle-path-validation.
The commands for running Experiment 6:
```bash
cd plonky2-merkle-path-validation
cargo build
cargo run
```
The code for Experiment 7 locates in folder safeprime.
The commands for running Experiment 7:
```bash
cd safeprime
go build
./main
```