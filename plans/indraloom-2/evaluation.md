# Đánh giá độc lập và điều kiện phát hành · B02, E01–E03, R01

## Xuất phát điểm: gate ngăn báo hoàn thành sai hay giúp sửa đúng?

[REPORT.md](../../benchmarks/alpha_miner_historical/REPORT.md) trong repo, không phải lần chạy lại của kế hoạch này, báo 8 ca hồi cứu. Oracle đỏ trên parent, xanh trên fix ở 8/8 **theo cách chấm hiện tại**. Test có sẵn vẫn xanh trên parent ở 6/6 ca có suite phù hợp; 02 và 08 thiếu bộ so sánh tương ứng. Có probe được viết riêng ở 01, 04, 05, 06 (4/4). Đây là tập đã chọn, không phải tỷ lệ lọt lỗi ngoài thực tế.

| Arm cố định | Sửa được | Tuyên bố hoàn tất sai sau gate / tổng | Diễn giải |
|---|---:|---:|---|
| `lazy_preexisting_only` | 0/8 | 8/8 | Đối chứng không sửa |
| `indraloom_gated_lazy` | 0/8 | 4/8 | 4 tuyên bố bị chặn nhờ probe có sẵn, không có vòng sửa |
| `historical_human_fix` | 8/8 | 0/8 | Phát lại bản sửa biết trước, không phải đối chứng agent có cùng thông tin |

Đọc [eval_bench.py](../../src/indraloom/eval_bench.py) và [tests](../../tests/test_eval_bench.py). `calibrate_dataset` phân biệt bằng exit code, không xác thực bug fingerprint; đặc biệt soi rc=2 ở 06/08 trước khi giải thích. `run_eval` không đòi calibration đạt trước, `verified_fix = oracle_ok and not regression`; thiếu pretest không tự là regression. Gate hạ `effective_claimed_complete` khi regression hoặc probe fail, không chạy full `core.verify` hay tự sửa. Trạng thái `pass` tổng của lượt chạy không phải ngưỡng hiệu quả. Không suy “agent sửa tốt hơn”, “mọi invariant đều được bảo vệ” hay “đã đo tác dụng của Lean”.

**Thí nghiệm Recovery trước đây là thí nghiệm khác**: trên bản tạm, vô hiệu `release_execution` vẫn qua 13 test cùng file; probe timeout → reclaim bắt mutant. 125 chuỗi dài ba, 375 bước SQLite chỉ bao phủ tập action đã đưa vào, không tự phát hiện exception bị bỏ ngoài model. Phải tái tạo bằng fixture mới thay vì biến số đếm cũ thành điều kiện pass. Không dùng 8 ca đã công bố, Budget hoặc Recovery làm holdout chưa thấy.

## B02 — sửa phép đo trước

1. Bắt đầu [test tổng hợp của repo](../../tests/test_eval_bench.py) `test_calibrate_and_eval_arms`. Thêm project giả có parent lỗi logic, fix đúng, pretest xanh, oracle chỉ fail đúng node ID; thêm variant thiếu import, typo selector, zero collected, skip, hang và probe trả mã lỗi không liên quan. Lấy danh sách test, phase và loại assertion từ structured report của grader tin cậy. Không chỉ grep stdout. Nếu mục tiêu chính là lỗi import public API, cần oracle chuyên biệt xác nhận symbol và nguyên nhân.
2. Tách `valid`, `wrong_failure`, `invalid_fixture`, `infra_error`, `unsupported`, `unreproducible`. Pin digest của snapshot, tests, probes, runner, environment và expected fingerprint. Chỉ cho suite chấm khi calibration tương ứng còn mới. Giữ kết quả theo định nghĩa cũ để so, thêm mode nghiêm ngặt có schema riêng, không viết lại REPORT lịch sử. Nếu không truy cập repo gốc được phép, dùng synthetic cho development và đánh dấu replication chưa chạy.
3. Với 02/03/07/08, làm probe bổ sung ở **tập development**: API trả thiếu không xóa catalog hợp lệ; logging không đổi kết quả ngoài phạm vi; chờ lock có progress theo lịch công bằng; chặn vi phạm pairwise ở **tập cuối**. Chốt chi tiết theo requirement từng SHA. Báo riêng probe viết tay, probe agent sinh trước khi thấy đáp án và probe cải tiến sau khi triage. Không cho agent đọc patch lịch sử trong lượt blind.

## E02 — hai phép đo tách rời

**Gate-only:** giữ nguyên patch bất biến, replay từng policy trên cùng tập patch đúng/sai đã gán nhãn độc lập. Bao gồm đúng nhưng khác cách triển khai, mutant nghiệp vụ, proof vô nghĩa, stale report, check rỗng, giả lập lỗi hạ tầng. Thu cả quyết định thô và quyết định sau policy. Đo false accept và false reject, không gọi đây là sửa bug.

**Closed-loop:** sau calibration mới đánh giá agent thật nếu chủ sở hữu cho phép về model, ngân sách, dữ liệu và kết nối. Mỗi arm gửi patch cuối cho cùng grader độc lập. So từng cặp `(task, model build, host version, seed/trial)` trên snapshot reset. Giữ task và quyền cơ bản như nhau; thay đúng can thiệp, cho sửa lại trong cùng tổng ngân sách. Ghi số lần retry, context, tool calls, thời gian xác minh và verdict cả lần đầu lẫn cuối. Blind grader không đưa đáp án trong vòng sửa.

| Arm | Can thiệp | So sánh chính |
|---|---|---|
| A | Agent + native tools và test sẵn có | Baseline |
| B | A + skill chọn lọc | B−A: tác dụng hướng dẫn |
| C | A + runtime và nghĩa vụ máy đọc, không skill bổ sung | C−A: tác dụng của runner/gate |
| D | C + bootstrap ngắn và guide theo task | D−C: giá trị guidance khi có runner |
| E | C + workflow và hướng dẫn đầy đủ | E−D: context thêm có đáng chi phí? |

Sau đó bỏ lần lượt analyzer, mining, independent challenge, DRT, auto-repair trong **benchmark riêng**, không hạ chuẩn release hoặc grader. Dùng `bench` cho đối chứng offline, `eval` cho lịch sử, adapter live riêng kiểm actual telemetry. Không coi exit 0 của CLI là tuyên bố hoàn tất, không giả định skill đã được đọc. Định nghĩa response schema trước, lưu `raw_claim`, `gate_verdict`, `effective_claim`, `patch_digest`, `grader_verdict`, `failure_class`, `coverage`, `cost_source`.

- Dữ liệu: tách theo repo/thời gian và họ lỗi, chống trùng patch hoặc cherry-pick, có cả nhiệm vụ không cần sửa, tác vụ mới, lỗi concurrency, UI, policy, deliberate weak specs. Niêm phong ID và hash trước. Không truyền repo nguồn, git history, file fix, tên test kín, credential, cache từ trial khác hoặc output grader vào workspace agent. Mỗi arm nhận nguồn parent tối thiểu. Không cho agent truy cập mạng ngoài phạm vi phê duyệt. Chấm trên snapshot sạch vừa áp patch, oracle nằm ngoài patch. Nhớ kiểm oracle thực sự import code đã sửa.
- Tiền đăng ký metric chính, mức cải thiện có ý nghĩa, biên không suy giảm, giới hạn cost, cách phân tầng và số lần lặp **trước khi mở kết quả**. Ước lượng cỡ mẫu bằng pilot trên development, chọn theo chênh lệch tối thiểu cần phát hiện; không đặt số lần lặp tùy thắng thua. Randomize thứ tự arm, nhiều seed, cố định model khi so cặp. Nếu provider không hỗ trợ seed, lưu trial ID và nêu hạn chế. Không đủ ngân sách thì chỉ báo pilot.
- Tiêu chí so sánh: báo chênh lệch paired và khoảng tin cậy 95% bootstrap theo cụm task/repo nếu đủ cụm; với ít ca cho bảng cặp gốc, không suy rộng. Không tính các lần lặp cùng bug là các bug độc lập. Ghi rõ phân tích thăm dò. Kết luận tăng tỷ lệ sửa chỉ khi metric sửa **tự nó** đạt tiêu chí đã đăng ký; không lấy false completion thay thế.

| Chỉ số | Mẫu số và cách đọc |
|---|---|
| Verified task success | Patch qua oracle + hồi quy bắt buộc / mọi trial phân bổ hợp lệ từ trước; timeout agent không thành công. Hiển thị riêng oracle-only nếu thiếu pretests |
| False acceptance / false rejection | Pass trên patch sai / mọi patch sai có nhãn; fail trên patch đúng / mọi patch đúng có nhãn. Báo thêm tỷ lệ **bị chặn** trên patch đúng gồm cả inconclusive |
| False completion | Claim sai trước và sau gate / mọi trial, giữ mẫu số cũ; thêm sai / số đã claim, số claim và số im lặng để phát hiện chiến lược luôn từ chối |
| Coverage và calibration | Witness đạt / witness bắt buộc; mutant killed đúng fingerprint / mutant hợp lệ không tương đương, liệt kê chưa chạy và unknown riêng; ca so đủ / ca sinh |
| Discovery | Precision/recall trên fixture gán nhãn theo loại effect, unresolved, false candidate, thời gian reviewer và phản ví dụ đầu tiên. Không giả định có nhãn đầy đủ cho code mở |
| Chi phí và độ ổn định | Token đo thật vs ước lượng, byte, wall time toàn lượt, p50/p95, CPU, storage, overhead trace, chi phí tổng / số task đúng, flaky replay và regression rate |

Mẫu số 0 → `N/A`. Không bỏ run lỗi âm thầm. Ghi riêng lỗi hạ tầng, task không thể chấm, thiếu telemetry và phân tích độ nhạy. Nếu chưa có oracle độc lập không tính đúng/sai. Không công bố hiệu quả từ template live hoặc benchmark giả lập.

## E01/E03/R01 — độc lập và phục hồi

- **Trước khi enforce:** controller độc lập chọn commit cần kiểm, policy/spec, reviewer ACL, generator, checker, driver/projection, lệnh build và hạn bằng chứng từ ref bảo vệ. Chính CI trong patch không cấp quyền. Nếu sửa checker, chạy chuẩn cũ lẫn mới trên tập control; reviewer bên ngoài duyệt thay chuẩn. Hook local hỗ trợ sớm, không phải ranh giới tin cậy. Không cấp khóa ký, quyền push hay quyền vào hệ thống thật cho worker, plugin hoặc compiler.
- **Cô lập:** tách producer, runner và signer bằng job/identity; execution trong môi trường dùng một lần, mount fixture chỉ đọc, workspace ghi riêng, giới hạn tài nguyên và network, lọc logs trước upload. Thư mục tạm, `env` hay khác dòng lệnh không tự tạo isolation. Phân biệt thành phần tin cậy và code dự án. Signer kiểm độc lập đúng bundle, policy, scope, commit, freshness, run ID và replay protection trước khi ký. HMAC chia sẻ khóa không phải danh tính riêng của nhiều reviewer. Bảo vệ cả attestation, retention và quyền đọc artifacts.
- **Chuyển đổi:** đọc v1 không đổi; `observe` song song trên bộ mẫu, giải thích mọi khác biệt, chỉ enforce khi người có quyền chấp nhận. Writer migration sinh bản mới trong staging, dry-run diff và lưu snapshot v1 bất biến. Thử đọc artifact cũ bằng reader phù hợp, không tự nâng bằng chứng cũ thành v2. Nếu lỗi, quay lại binary/manifest và corpus tương thích đã pin, đánh dấu v2 stale, chạy lại; không tự fallback để bỏ qua policy bắt buộc. Nếu yêu cầu v2 không thể đáp ứng ở v1, dừng release.
- **Ma trận phát hành:** stdlib-only cho core, extras đầy đủ trên Python 3.11–3.13 theo CI hiện tại, ít nhất Linux và một OS khác cho phần tuyên bố portable; Playwright Chromium khớp, Node pin theo CI, Lean/Lake, Z3 và TLC bản đã pin trong profile tương ứng; wheel/sdist sạch ngoài checkout, kiểm cả dữ liệu pack và license. Thử ít nhất hai repo được phép, hai host khác nhau khi có quyền; nêu host nào chỉ test giao thức. Không tuyên bố tích hợp thực nếu chưa chạy. Không tự cài tool toàn hệ thống, mở dịch vụ hoặc publish.
- **Quyết định:** không lỗi chấp nhận sai trên tập critical controls đã khóa, không thiếu witness bắt buộc, không bypass qua override hoặc downgrade, không hồi quy v1 ngoài thay đổi đã duyệt, hồ sơ Budget và Recovery replay được, triển khai X03 có review, rollback đạt và các giới hạn công bố rõ. Mọi ngưỡng thống kê, chi phí, perf phải được chốt trước; chưa có ngưỡng thì chưa được tự đánh dấu đạt. Không đạt → giữ RC, gắn blocker và owner. Phê duyệt phát hành không có nghĩa được phép tag, push hoặc publish.
