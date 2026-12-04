use obscuravm_core::flow::{br_sites, DetectOptions};
use obscuravm_core::image::ElfImage;
use obscuravm_core::solve::{run, Budget, Value};

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let limit: usize = std::env::args().nth(2).map(|s| s.parse().unwrap()).unwrap_or(20);
    let img = ElfImage::open(&path).unwrap();
    let sites = br_sites(&img, DetectOptions::default());
    let mut sym = 0usize;
    let mut op = 0usize;
    let mut unknown = 0usize;
    let mut resolved = 0usize;
    let mut shown = 0usize;

    for s in &sites {
        let entry = s.func_start.unwrap_or(s.block_start);
        let out = run(&img, entry, Budget { max_steps: 150, ..Default::default() });
        if out.candidates(s.br).is_some() {
            resolved += 1;
            continue;
        }
        match out.br_values.get(&s.br) {
            Some(Value::Sym(i)) => {
                sym += 1;
                if shown < limit {
                    println!("sym  br={:x} <- x{} (entry)", s.br, i);
                    shown += 1;
                }
            }
            Some(Value::Op(kind, _, _)) => {
                op += 1;
                if shown < limit {
                    println!("op   br={:x} {op:?}", s.br);
                    shown += 1;
                }
            }
            Some(Value::Known(_)) => {}
            _ => unknown += 1,
        }
    }
    println!("\nresolved={resolved} sym={sym} op={op} unknown={unknown}");
}
