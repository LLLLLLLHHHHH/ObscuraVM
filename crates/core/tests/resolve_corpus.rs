//! 语料级对拍：引擎解出的 `BR` 目标必须与备份实现的补丁报告一致。
//!
//! 两个外部输入（都不入库）：
//!   `OBSCURAVM_FIXTURE` —— 被分析的镜像
//!   `OBSCURAVM_GOLDEN`  —— 备份实现写出的 patch-report.txt
//!
//! 断言的是**共享站点上的目标零冲突**——正确性是硬线。覆盖率（解出多少）是能力，
//! 由基准程序跟踪，不在这里设阈值。

use std::collections::BTreeMap;

use obscuravm_core::flow::resolve;
use obscuravm_core::image::ElfImage;

fn parse_golden(text: &str) -> BTreeMap<u64, u64> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("[PATCH] 0x") else { continue };
        let Some((a, rest)) = rest.split_once(" ---> 0x") else { continue };
        let Some((b, _)) = rest.split_once(' ') else { continue };
        if let (Ok(a), Ok(b)) = (u64::from_str_radix(a, 16), u64::from_str_radix(b, 16)) {
            out.insert(a, b);
        }
    }
    out
}

#[test]
fn shared_targets_match_backup() {
    let (Ok(fixture), Ok(golden)) =
        (std::env::var("OBSCURAVM_FIXTURE"), std::env::var("OBSCURAVM_GOLDEN"))
    else {
        return;
    };
    if !std::path::Path::new(&fixture).exists() || !std::path::Path::new(&golden).exists() {
        return;
    }

    let img = ElfImage::open(&fixture).expect("open fixture");
    let oracle = parse_golden(&std::fs::read_to_string(&golden).expect("read golden"));
    let (_, resolved) = resolve(&img, true);

    let (mut shared, mut conflict) = (0usize, Vec::new());
    for (br, target) in &resolved {
        match oracle.get(br) {
            Some(want) if want == target => shared += 1,
            Some(want) => conflict.push((*br, *target, *want)),
            None => {}
        }
    }
    assert!(shared > 0, "no overlap with golden");
    assert!(
        conflict.is_empty(),
        "{} conflicting targets; first few: {:?}",
        conflict.len(),
        &conflict[..conflict.len().min(5)]
    );
}
