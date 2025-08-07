use plonky2::field::types::Sample;
use plonky2::plonk::circuit_data::{CircuitConfig, CircuitData};
use plonky2::plonk::config::{GenericConfig, Hasher, PoseidonGoldilocksConfig};
use plonky2::util::timing::TimingTree;
use plonky2::{
    hash::poseidon::PoseidonHash,
    iop::witness::{PartialWitness, WitnessWrite},
    plonk::circuit_builder::CircuitBuilder,
};

pub type C = PoseidonGoldilocksConfig;
pub const D: usize = 2;
pub type F = <C as GenericConfig<D>>::F;

use log::Level;
use plonky2::plonk::prover::prove;

fn init_logger() {
    let _ = env_logger::builder()
        .filter_level(log::LevelFilter::Info)
        .is_test(true)
        .try_init();
}

// const NUM_HASHES: usize = 140 * 1024;
const MERKLE_DEPTH: [usize; 3] = [16, 18, 20];
const POW_BATCH_SIZE: [usize; 7] = [10, 11, 12, 13, 14, 15, 16];

const NUM_ITERATIONS: usize = 5;

fn main() {
    init_logger();

    for pow_batch_size in POW_BATCH_SIZE.iter() {
        for merkle_depth in MERKLE_DEPTH.iter() {
            println!(
                "pow_batch_size: {}, merkle_depth: {}",
                pow_batch_size, merkle_depth
            );
            let num_total_hashes = ((1 << pow_batch_size) as usize) * merkle_depth;
            println!("num_total_hashes: {}", num_total_hashes);
            for iter in 0..NUM_ITERATIONS {
                println!("Iteration: {}", iter);
                let config = CircuitConfig::standard_recursion_config();

                let mut builder = CircuitBuilder::<F, D>::new(config);

                let preimage_list = builder.add_virtual_targets(num_total_hashes);

                let expected_hashes = builder.add_virtual_hashes(num_total_hashes);

                for (i, &preimage) in preimage_list.iter().enumerate() {
                    let hash = builder.hash_n_to_hash_no_pad::<PoseidonHash>(vec![preimage]);

                    builder.connect_hashes(hash, expected_hashes[i]);
                }

                let mut inputs = Vec::with_capacity(num_total_hashes);
                for _ in 0..num_total_hashes {
                    inputs.push(F::rand());
                }

                // let expected_hash_data = PoseidonHash::hash_no_pad(&[input_data]);
                let mut expected_hash_outputs = Vec::with_capacity(num_total_hashes);
                for &input in inputs.iter() {
                    expected_hash_outputs.push(PoseidonHash::hash_no_pad(&[input]));
                }

                let mut pw = PartialWitness::<F>::new();
                pw.set_target_arr(&preimage_list, &inputs).unwrap();
                for i in 0..num_total_hashes {
                    pw.set_hash_target(
                        expected_hashes[i].clone(),
                        expected_hash_outputs[i].clone(),
                    )
                    .unwrap();
                }

                let mut timing = TimingTree::new("prove", Level::Info);
                let data = builder.build::<C>();
                let CircuitData {
                    prover_only,
                    common,
                    verifier_only: _,
                } = &data;
                let proof = prove(&prover_only, &common, pw, &mut timing).expect("Prove fail");
                timing.print();

                let curr_time = std::time::Instant::now();
                data.verify(proof).expect("Verify fail");
                println!("Verify time: {:?} ms", curr_time.elapsed().as_millis());
            }
        }
    }
}
