use anyhow::Result;
use log::Level;
use std::env;

use plonky2::field::types::{Field, PrimeField64};
use plonky2::hash::poseidon::PoseidonHash;
use plonky2::iop::witness::{PartialWitness, WitnessWrite};
use plonky2::plonk::circuit_builder::CircuitBuilder;
use plonky2::plonk::circuit_data::{CircuitConfig, CircuitData};
use plonky2::plonk::config::{GenericConfig, Hasher, PoseidonGoldilocksConfig};
use plonky2::plonk::prover::prove;
use plonky2::util::timing::TimingTree;

/// A helper to initialize a logger with INFO level.
fn init_logger() {
    let _ = env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .is_test(true)
        .try_init();
}

fn main() -> Result<()> {
    // Optionally, parse a command-line argument to set the number of multi-swaps.
    let args: Vec<String> = env::args().collect();
    let num_multi_swaps: usize = if args.len() > 1 {
        args[1].parse().unwrap_or(2)
    } else {
        2
    };

    init_logger();

    // ---------------------------
    // 1) Circuit Configuration
    // ---------------------------
    // We'll use a standard recursion config for a small demo. D=2 for "depth" in Plonky2.
    const D: usize = 2;
    type C = PoseidonGoldilocksConfig;
    type F = <C as GenericConfig<D>>::F;

    let config = CircuitConfig::standard_recursion_config();
    let mut builder = CircuitBuilder::<F, D>::new(config);

    // ---------------------------
    // 2) Virtual Targets (Wires)
    // ---------------------------
    // We'll have:
    // - A list of "preimages" (num_multi_swaps in length),
    // - One random_challenge,
    // - One prime_challenge,
    // - A corresponding quotient for each preimage,
    // - The expected remainder results for each preimage.
    let preimage_list = builder.add_virtual_targets(num_multi_swaps);
    let random_challenge = builder.add_virtual_target();
    let prime_challenge = builder.add_virtual_target();

    // The quotient is also a witness for each swap.
    let quotient_list = builder.add_virtual_targets(num_multi_swaps);

    // The final remainders ("expected_results") that we want to check.
    let expected_results = builder.add_virtual_targets(num_multi_swaps);

    // ---------------------------
    // 3) Public Inputs
    // ---------------------------
    // For demonstration, we register them all as public.
    // In real usage, you might want only certain values to be public.
    for &preimage in &preimage_list {
        builder.register_public_input(preimage);
    }
    builder.register_public_input(random_challenge);
    builder.register_public_input(prime_challenge);

    for &expected_result in &expected_results {
        builder.register_public_input(expected_result);
    }

    // ---------------------------
    // 4) Enforce sum - quotient*p = remainder
    //    in the field, plus a range check
    // ---------------------------
    //
    // We'll do:
    //    sum = hash(preimage) + random_challenge
    //    sum - (quotient * prime_challenge) = remainder
    //
    // Then connect remainder to `expected_results[i]`.
    // We also range-check them so they are below 2^B. If you want to handle
    // bigger ranges, update `RANGE_BITS` accordingly.
    const RANGE_BITS: usize = 32; // Adjust this if you want bigger range checks.
    for (i, &preimage) in preimage_list.iter().enumerate() {
        // 4a) Poseidon-hash the preimage in-circuit
        let hash_out = builder.hash_n_to_hash_no_pad::<PoseidonHash>(vec![preimage]);
        let hash_first = hash_out.elements[0];

        // 4b) sum = hash + random_challenge
        let sum = builder.add(hash_first, random_challenge);

        // 4c) sum - quotient * prime_challenge = remainder
        let product = builder.mul(quotient_list[i], prime_challenge);
        let mod_result = builder.sub(sum, product);

        // 4d) remainder must match `expected_results[i]`
        builder.connect(mod_result, expected_results[i]);

        // 4e) Range checks
        //
        // This ensures remainder < 2^RANGE_BITS
        // and prime < 2^RANGE_BITS in *integer* sense.
        // It does NOT guarantee remainder < prime explicitly.
        builder.range_check(expected_results[i], RANGE_BITS);
        builder.range_check(prime_challenge, RANGE_BITS);

        // CP Simulation.
        let hash_out_cp_1 = builder.hash_n_to_hash_no_pad::<PoseidonHash>(vec![preimage]);
        let hash_out_cp_2 = builder.hash_n_to_hash_no_pad::<PoseidonHash>(vec![preimage]);
        builder.connect_hashes(hash_out_cp_1, hash_out_cp_2);
    }

    // ---------------------------
    // 5) Partial Witness (Filling values)
    // ---------------------------
    // We'll do a small example: random_challenge=7, prime_challenge=11,
    // and preimages=1,2,... for demonstration. You can set them to anything
    // that fits in the field (and within 2^RANGE_BITS if you want the range-check to pass).

    let mut pw = PartialWitness::new();

    let random_challenge_value = F::from_canonical_u64(7);
    let prime_challenge_value = F::from_canonical_u64(11);

    // Write these into the witness
    pw.set_target(random_challenge, random_challenge_value)?;
    pw.set_target(prime_challenge, prime_challenge_value)?;

    // For each preimage, compute the "true" quotient and remainder outside the circuit
    // using integer division. Then supply those as witness values so the circuit
    // constraints will pass.
    for i in 0..num_multi_swaps {
        let preimage_value = F::from_canonical_u64((i + 1) as u64);
        pw.set_target(preimage_list[i], preimage_value)?;

        // (1) Poseidon-hash in the same manner
        let hash_value = PoseidonHash::hash_no_pad(&[preimage_value]);
        let sum_value = hash_value.elements[0] + random_challenge_value;

        // (2) Convert to small integers to do integer math
        //     (OK if everything fits in 64-bit).
        let sum_int = sum_value.to_canonical_u64();
        let prime_int = prime_challenge_value.to_canonical_u64();

        // (3) Standard integer quotient & remainder
        let quotient_int = sum_int / prime_int;
        let remainder_int = sum_int % prime_int;

        // (4) Convert back to field elements
        let quotient_value = F::from_canonical_u64(quotient_int);
        let expected_result_value = F::from_canonical_u64(remainder_int);

        // (5) Set in the witness
        pw.set_target(quotient_list[i], quotient_value)?;
        pw.set_target(expected_results[i], expected_result_value)?;
    }

    println!("Number of MultiSwaps: {}", num_multi_swaps);

    // ---------------------------
    // 6) Build & Prove
    // ---------------------------
    // builder.print_gate_counts(0);

    let data = builder.build::<C>();
    let CircuitData {
        prover_only,
        common,
        verifier_only: _,
    } = &data;

    // Create the proof
    for _ in 0..10 {
        let pw = pw.clone();
        let mut timing = TimingTree::new("prove", Level::Info);
        let proof = prove(prover_only, common, pw, &mut timing)?;
        timing.print();

        // ---------------------------
        // 7) Verify
        // ---------------------------
        let curr_time = std::time::Instant::now();
        data.verify(proof)?;
        println!("Verification time: {:?} ms", curr_time.elapsed().as_millis());
    }

    Ok(())
}
