use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let limit: usize = std::env::args().nth(2).map(|s| s.parse().unwrap()).unwrap_or(10);
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let mut shown = 0;
    for s in &sites {
        let entry = s.func_start.unwrap_or(s.block_start);
        let out = run(&img, entry, Budget { max_steps: 400, max_states: 64 });
        if out.target_of(s.br).is_some() { continue }
        let form = match out.br_values.get(&s.br) {
            Some(Value::Known(v)) => format!("known {v:#x}"),
            Some(Value::Sym(i)) => format!("sym x{i}"),
            Some(Value::Op(..)) => "op".to_string(),
            _ => "unknown".to_string(),
        };
        println!("{:x}\t{}", s.br, form);
        shown += 1;
        if shown >= limit { break }
    }
}
