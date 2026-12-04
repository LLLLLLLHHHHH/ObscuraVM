//! 差分对拍：求值器对单条数据处理指令的结果，必须与真实 CPU（unicorn）一致。
//!
//! 向量由 `scripts/gen_diff_vectors.py` 从样本真实指令流采样生成，不入库：
//!   `OBSCURAVM_DIFF_VECTORS` 指向 JSON 行文件（缺失则 skip）。
//!
//! 判据（求值器的根本契约）：**凡给出具体值，必须与 unicorn 相同**。
//! 给未知（未建模指令、宽表达式退化）允许——那是保守，不是错误。但给出一个与硬件
//! 不符的具体值绝不允许：那正是会写出错误跳转补丁的根源。

use obscuravm_core::image::ElfImage;
use obscuravm_core::isa::sem::Reg;
use obscuravm_core::solve::state::Flags;
use obscuravm_core::solve::{step, Memory, Regs, Value};

const BASE: u64 = 0x4000_0000;

/// 极简 JSON 行解析：只认本脚本产出的固定形态，不引第三方依赖。
mod mini {
    pub fn u64_field(line: &str, key: &str) -> Option<u64> {
        let i = line.find(&format!("\"{key}\":"))? + key.len() + 3;
        let rest = line[i..].trim_start();
        let end = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
        rest[..end].parse().ok()
    }

    /// 取 `"x": [..]` 中第 `which` 次出现的数组（0=in, 1=out）。
    pub fn x_array(line: &str, which: usize) -> Vec<u64> {
        let mut from = 0;
        for _ in 0..=which {
            from = line[from..].find("\"x\":").map(|p| from + p + 4).unwrap_or(line.len());
        }
        let lb = line[from..].find('[').map(|p| from + p + 1).unwrap_or(from);
        let rb = line[lb..].find(']').map(|p| lb + p).unwrap_or(lb);
        line[lb..rb]
            .split(',')
            .filter_map(|t| t.trim().parse().ok())
            .collect()
    }

    pub fn wrote(line: &str) -> Vec<usize> {
        let Some(i) = line.find("\"wrote\":") else { return Vec::new() };
        let lb = line[i..].find('[').map(|p| i + p + 1).unwrap_or(i);
        let rb = line[lb..].find(']').map(|p| lb + p).unwrap_or(lb);
        line[lb..rb].split(',').filter_map(|t| t.trim().parse().ok()).collect()
    }

    pub fn flag(line: &str, key: &str) -> bool {
        line.find(&format!("\"{key}\":"))
            .map(|i| line[i..].contains("true") && line[i..i + key.len() + 8].contains("true"))
            .unwrap_or(false)
    }
}

fn flags_from_nzcv(nzcv: u64) -> Flags {
    Flags {
        n: nzcv & (1 << 31) != 0,
        z: nzcv & (1 << 30) != 0,
        c: nzcv & (1 << 29) != 0,
        v: nzcv & (1 << 28) != 0,
    }
}

fn nzcv_from_flags(f: Flags) -> u64 {
    (u64::from(f.n) << 31) | (u64::from(f.z) << 30) | (u64::from(f.c) << 29) | (u64::from(f.v) << 28)
}

#[test]
fn step_matches_unicorn() {
    let Ok(path) = std::env::var("OBSCURAVM_DIFF_VECTORS") else { return };
    let Ok(text) = std::fs::read_to_string(&path) else { return };

    let mut checked = 0usize; // 本引擎给出具体值、与 unicorn 比对过的 (reg/flag) 次数
    let mut concrete_regs = 0usize;
    let mut mismatches: Vec<String> = Vec::new();

    for line in text.lines() {
        let Some(w) = mini::u64_field(line, "w") else { continue };
        let w = w as u32;
        let inx = mini::x_array(line, 0);
        let outx = mini::x_array(line, 1);
        if inx.len() != 31 || outx.len() != 31 {
            continue;
        }
        let in_nzcv = line.find("\"in\":").and_then(|i| mini::u64_field(&line[i..], "nzcv")).unwrap_or(0);
        let out_nzcv = line.find("\"out\":").and_then(|i| mini::u64_field(&line[i..], "nzcv")).unwrap_or(0);
        let wrote = mini::wrote(line);
        let touches_flags = mini::flag(line, "flags");

        // 单指令镜像 + 一页 RX（指令本身不访存，内存不参与）
        let img = ElfImage::from_flat(w.to_le_bytes().to_vec(), BASE).unwrap();
        let mut regs = Regs::default();
        for (i, v) in inx.iter().enumerate() {
            regs.set(Reg::X(i as u8), Value::Known(*v));
        }
        regs.flags = Some(flags_from_nzcv(in_nzcv));
        let mut mem = Memory::default();
        step(&img, &mut mem, &mut regs, BASE);

        for &i in &wrote {
            if i >= 31 {
                continue;
            }
            if let Some(got) = regs.x(i as u32).get() {
                concrete_regs += 1;
                checked += 1;
                if got != outx[i] {
                    mismatches.push(format!(
                        "{w:#010x} x{i}: ours {got:#x} != hw {:#x}",
                        outx[i]
                    ));
                }
            }
        }
        if touches_flags {
            if let Some(f) = regs.flags {
                checked += 1;
                let got = nzcv_from_flags(f);
                if got != out_nzcv {
                    mismatches.push(format!("{w:#010x} flags: ours {got:#x} != hw {out_nzcv:#x}"));
                }
            }
        }
    }

    assert!(checked > 0, "no vectors checked — empty or malformed file?");
    assert!(
        mismatches.is_empty(),
        "{} mismatches out of {} concrete checks ({} concrete regs). first few:\n{}",
        mismatches.len(),
        checked,
        concrete_regs,
        mismatches.iter().take(15).cloned().collect::<Vec<_>>().join("\n")
    );
    eprintln!("diff_unicorn: {checked} concrete checks, 0 mismatch");
}
