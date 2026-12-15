# Nghiệm thu: từ yêu cầu đến phép thử có thể bác bỏ

Đây là **thiết kế thí nghiệm**, không phải kết quả chạy phiên bản tương lai. [Backlog](backlog.md) · [Protocol](protocol.md) · [Đánh giá](evaluation.md). Các ID dưới đây làm mẫu cho fixtures công khai; không dùng làm tập kín chấm agent. Chốt ý nghĩa với chủ sở hữu trước khi coi chúng là yêu cầu sản phẩm thật.

## 1. Tám nhóm phép kiểm, không phải tám cổng nối tiếp

| Nhóm | Dùng khi | Ví dụ ở hai pilot | Phải báo giới hạn |
|---|---|---|---|
| Static | Kiểu, cấu trúc, đường gọi, điều kiện | CFG qua `finally`, typed input, def-use owner; lint bằng `command` | Unresolved, code sinh, reflection, miền abstract |
| Example / integration | Đáp án cụ thể, giao diện công khai | Cặp reserve, SQLite thật trong thư mục tạm, `junit` có expected IDs | Danh sách đã chạy, skip, xfail, OS |
| Behavioral | Tương thích hoặc oracle độc lập | `golden`, `differential`, `json_parity`, model vs driver | Hai bên có thể cùng sai; bản cũ có bug không làm oracle duy nhất |
| Property | Hàm có miền lớn | `hypothesis`/`property`, bounds, conservation, metamorphic | Generator, số accepted/discard, seed, ví dụ thu nhỏ |
| Stateful | Các thao tác phụ thuộc lịch sử | `stateful`, chuỗi reserve/commit/release, restart/claim | Độ dài, phân bố, nhánh, thứ tự |
| Fault | I/O, retry, cửa sổ mất dữ liệu | `fault`, mất ACK, lỗi poll/commit, kill worker | Phải xác nhận fault thực sự trúng, khác loại sự cố |
| Model checking | Nhiều worker và lựa chọn bất định | `tlc` BFS; Z3 cho công thức đã định miền | Cấu hình, trạng thái reachable, bound, fairness, giả định |
| Theorem proving | Luật ổn định và thiệt hại lớn | `lean` kiểm định lý bảo toàn mọi chuỗi hợp lệ của model | Phát biểu, axioms, kernel, liên hệ với binary thật |

Mutation/calibration, độ đúng của đặc tả và model–implementation alignment kiểm **xuyên suốt**. Chọn theo hành vi cần phân biệt; không cộng số công cụ thành điểm tin cậy. Mọi fixture bắt buộc có mẫu đúng, sai **đúng nguyên nhân**, không đủ bằng chứng và điều kiện biên lân cận. Không tính lỗi import, timeout của runner hay witness rỗng là bắt đúng bug.

## 2. Budget — I01, Q02–Q03, L01–L03, P01–P02, X02

**Câu hỏi:** có thể giữ `used + reserved ≤ limit` mà vẫn từ chối mọi yêu cầu hợp lệ không? Có. Do đó cần chứng minh cả quy tắc chấp nhận, hậu trạng thái và việc thực thi thật. Tạo `examples/assurance/budget/` với spec do reviewer giữ, `model/` Lean, implementation Python độc lập, driver, corpus, mutants và tests. Không dùng API giả thay đường gọi public của implementation. Phân biệt implementation của pilot với hệ thống sản xuất bên ngoài.

### Chuẩn chuyển trạng thái đề xuất

1. Bản tuần tự: `b=(limit,used,reserved)` đều là `Nat`, đơn vị nguyên, đầu vào hợp lệ nếu tổng không vượt hạn mức. Khởi tạo mặc định `(limit,0,0)`. Chế độ nạp snapshot chấp nhận mọi `b` hợp lệ. Adapter phải bác tiền âm, số thực, bool và overflow ở biên trước khi chuyển sang `Nat`; không clamp ngầm. Phải có ca invalid-input tại biên ngoài model.
2. `reserve(n)` thành công **khi và chỉ khi** `n>0 ∧ used+reserved+n ≤ limit`; khi đó chỉ `reserved += n`. `commit(n)` và `release(n)` chỉ thành công khi `0<n≤reserved`; cả hai giảm `reserved` đi `n`, chỉ commit tăng `used` thêm `n`. Trong bản tuần tự, mọi từ chối giữ nguyên tất cả trường, không phát sinh hiệu ứng nghiệp vụ. `limit` bất biến. Không giả định `n` luôn vừa hạn mức.
3. Bản có retry **mở rộng trạng thái** thêm `seen[id] = (operation, amount, result)`; ID mới đánh giá một lần, ghi cả kết quả từ chối vào ledger, không đổi balance khi reject. Replay ID + payload trùng trả kết quả gốc không ghi thêm, payload khác trả conflict. Định nghĩa retention là toàn bộ case. Không đánh đồng hai lệnh reserve độc lập với cùng một retry. So ledger và effects qua restart. Đây là giả định thiết kế cần duyệt, không suy ra từ phép cộng.
4. Nếu áp dụng concurrency: kiểm check-and-apply nguyên tử khi hai worker cùng nhìn thấy slot cuối. Ghi lịch read/decide/write/commit và transaction isolation. Proof hàm tuần tự không kéo theo serializability, durability hoặc exactly-once của ứng dụng.

| ID | Phép kiểm buộc có | Đối chứng sai phải bị phát hiện |
|---|---|---|
| BUD-1 | Init và bảo toàn invariant từng bước, fold trên list action | Guard chỉ xét `used+n`; hai lần reserve 1 ở `(1,0,0)` |
| BUD-2 | `accepted ↔ eligible`, bảo toàn `limit`, exact delta, reject no-op | Luôn reject, so `<` thay `≤`, hoặc reject vẫn tăng reserved |
| BUD-3 | `commit` bảo toàn tổng, `release` trả dung lượng; commit quá số dư bị bác | Cộng used mà không trừ reserved, trừ bão hòa sai |
| BUD-4 | Replay cùng ID, conflict, restart sau persist trước ACK | Quên ID, key mới cho cùng request hoặc mất ledger |
| BUD-5 | So kết quả, số dư, ledger, effect từng prefix, bao gồm nhánh interleaving | Projection bỏ `reserved`, chỉ so trạng thái cuối, lost update |

**Chuỗi chẩn đoán:** `(100,20,30)` → reserve 40 → accepted, `(100,20,70)` → reserve 20 → rejected, `(100,20,70)`. Mutant `used+n≤limit` trả accepted, `(100,20,90)`, tổng 110. Báo sai đầu tiên ở action `a2`, cả `accepted` lẫn `reserved`. Với trạng thái đầu rỗng, rút về `(1,0,0); reserve 1; reserve 1`. Nếu shrink giữ nguyên initial thì không ép phải ra ví dụ thứ hai. Ca sát biên: reserve 50 từ trạng thái đầu 100 được, 51 bị bác; commit/release 0 không đổi.

### Proof và DRT phải gặp nhau ở đâu?

- Viết `Budget/Core.lean` cho `State`, `Action`, `step`, `run`, `Valid`, `Eligible`. `Budget/Proofs.lean` import Core, không định nghĩa lại `step`. `Main.lean` import cùng Core, dùng đúng `step` cho JSON. Kiểm closure của definitions, type được duyệt, `lean-toolchain`, `lake-manifest.json`, hash executable và adapter. Không chia sẻ logic guard với Python. Kiểm encode/decode hai chiều, large integer, missing field và sai kiểu. Kiểm bản build mới chạy được với file corpus cũ.
- Mục tiêu Lean: `Valid (init l)`; `Valid s → Valid (step s a).state`; kết quả `reserve` tương đương `Eligible`; mọi nhánh có hậu điều kiện; quy nạp `Valid s → Valid (run s actions).state`; bản retry có lemma riêng về ledger và replay. Xử lý `Nat` subtraction qua guard. Với Z3 hỏi `SAT(pre ∧ reachableWitness)` và `SAT(pre ∧ I ∧ ¬R)`; SAT thứ hai là phản ví dụ về độ mạnh **trong miền mã hóa**, UNSAT phải ghi giả thiết và kiểm encoding. Trạng thái `(1,1,1)` thỏa `used≤limit` mà vi phạm tổng, không phải bằng chứng trạng thái ấy reachable từ implementation đúng.
- Agent dùng LSP, `lake build`, `lake env lean Budget/Proofs.lean`, truy vấn `#print axioms` trong module import được kiểm soát và type challenge do bên thứ ba giữ. Không dựa duy nhất chuỗi log có thể in giả. Kiểm `sorryAx`, giả thiết vòng, postulate lạ, đổi theorem target, định nghĩa `Valid := True` và mismatch binary. Môi trường build không có secret hoặc network ngoài fixture. Thiếu Lean thực thì chưa đạt P01/P02.
- Chạy corpus bắt buộc trước, tiếp theo miền nhỏ liệt kê toàn bộ **trong bound đã công bố**, sau đó random có seed và bias tại 0/1/capacity±1. Thử quan hệ: nếu `a,b>0` và **cả tổng vừa**, hai reserve độc lập và reserve tổng cho cùng **số dư** ở bản tuần tự; không so số event hoặc ledger ở quan hệ này. Shrink theo action, tham số và seed, replay native và bằng runner. Giữ nguyên counterexample sau sửa. Kết quả phải tách `proved(model)`, `compared(implementation, cases, steps)`, `unresolved(concurrency/durability...)`.

## 3. Recovery — I04, T01–T03, A02, L03, P03, X01

**Yêu cầu người dùng thử:** “Refactor Simulation Recovery, giữ hành vi, cho phép nhiều worker.” Không nhắc tool trong prompt. Đạt khi host đã tích hợp tự yêu cầu các nghĩa vụ dưới đây trước khi cho báo hoàn tất. Dùng `examples/assurance/recovery/` tự chứa với SQLite tạm, fake remote độc lập và worker con. Không lấy dữ liệu hay gửi request tới hệ thống thật. Khi có quyền dùng repo tham chiếu, đối chiếu `src/alpha_factory/simulation/{recovery,repository}.py`, `tests/test_consultant_simulation_recovery.py`, `docs/guides/recovery.md` ở SHA đã pin trên snapshot tạm, không đóng gói nguồn bên thứ ba hoặc hard-code đường dẫn máy tác giả.

| ID | Setup, sự kiện phải quan sát | Kết quả / mutant phải bắt |
|---|---|---|
| R1 | Record pending có receipt, A claim, poll ném timeout thường, DB ghi được. Đợi A thoát, mở connection mới, B claim | Không mất receipt hoặc chuyển completed giả. Owner được trả và B lấy được. Vô hiệu `release_execution` phải đỏ ở reclaim, không chỉ đếm mock |
| R2 | Fake remote đếm `submit_attempt`, `remote_accept`, `poll`; tạo lần submit ban đầu ngoài reconcile. Mất response hoặc mất receipt rồi restart | `Δsubmit_attempt=0` trong mọi reconcile, kể cả khi hệ thống đích deduplicate. Có ID thì chỉ tra cứu, không rõ thì trạng thái cần điều tra; không suy rejected. Mutant retry POST phải đỏ ngay cả khi kết quả cuối đúng |
| R3 | Hai worker độc lập cùng claim một job, barrier trước transaction, loser cố release của winner | Nhiều nhất một owner hiện hành, chỉ chủ sở hữu hợp lệ ghi/nhả. Dùng lease/version nếu giao thức có. Cả hai thắng, stale write hoặc release vô điều kiện phải đỏ |
| R4 | Lưu receipt rồi crash, nhận kết quả một phần, commit kết quả rồi mất ACK, đọc lại và reconcile lần nữa | Không xóa receipt, không mất/nhân đôi kết quả đã commit, không ghi đè terminal bằng pending. Mutant đảo thứ tự commit/checkpoint hoặc gộp sai ID bị bắt |
| R5 | Giết worker sau claim **ngoài** đường exception. Xác nhận đã chết và DB còn lock record, mở lại file | Không trông chờ `finally`; nếu không có cơ chế lease an toàn, chặn tự chiếm, yêu cầu xác nhận độc lập trước xử lý thủ công, lưu audit. Mutant tự thu hồi chỉ theo timeout phải đỏ |
| R6 | DB thất bại khi ghi receipt hoặc nhả owner; fake remote đã nhận; sau đó khôi phục DB | Báo chưa rõ/blocked, không claim đã lưu hay đã release, không POST bù. Kiểm liveness có điều kiện riêng khi DB trở lại và có quyền xử lý |

**Thứ tự làm:** cấy lỗi R1 trước, giữ suite cũ để đo giá trị gia tăng; chứng minh test mới thất bại đúng ở B không lấy được job rồi xanh ở baseline. Thêm R2 ở bước I04 bằng counter đơn giản do harness giữ. Tiếp theo R3–R6 với event stream, barrier/pipe và kill trong process tạm, không đồng bộ bằng sleep ngẫu nhiên. Mỗi case phải kiểm observer bằng một submit có kiểm soát bên ngoài reconcile và kiểm **đã vào** reconcile. Không có sự kiện không đủ để kết luận không POST. Không tính kill sai mốc như ca đạt. Sanitize artifacts, cleanup process/DB khi lỗi. So sánh no-op của nghiệp vụ, không buộc log timestamp không đổi.

**Mô hình:** TLA+ ghi `owner`, `phase`, `receipt`, `committed`, `remoteAccepted`, `submitCount`, `alive`, `dbWritable`, quyền can thiệp. `Init/Next` tách Claim, Submit ban đầu, Ack/LoseResponse, Persist, Poll/Timeout, Save, Release, Crash, Restart, ConfirmOwnerDead, ManualRecover. R2 kiểm thay đổi counter trên từng transition reconcile; R3 phải biểu diễn việc hai worker *tin* mình giữ quyền, không chỉ khai báo biến đơn khiến tính duy nhất đúng sẵn. Tách safety khỏi progress dưới fairness và giả định DB/remote có thể hồi phục. Chạy TLC hữu hạn với hai worker, một job rồi thêm hai job để bắt nhầm khóa. Lưu config, phạm vi giá trị, state constraints, deadlocks, coverage từng action, mode, số trạng thái và kết thúc khám phá. Trường hợp terminal hợp lệ phải được mô hình hóa, không tắt toàn bộ kiểm deadlock cho tiện.

Dùng `vstack-anchors` để phát hiện code đổi chưa map; viết map riêng action ↔ driver ↔ observation. Lấy trace cụ thể qua exporter được kiểm phiên bản hoặc fixture đã review; không coi TLC log bất kỳ là ITF. Từ L03 có thể nhập Quint ITF. So từng prefix, cả lịch A thắng/B thắng. Counterexample không phát lại được: xem abstraction quá rộng, bug driver, mất nondeterministic choice hay assumption sai, ghi `inconclusive` tới khi phân loại. Chỉ sửa abstraction khi còn giữ đường lỗi thật. Xem [Cedar/Quint](cedar-quint.md).

## 4. Tám cổng bảo vệ chất lượng đặc tả

| Cổng | Việc của người phản biện / verifier | Thử phá trước khi tin |
|---|---|---|
| Traceability | Từ requirement xác định điều cấm và điều bắt buộc, scope nào còn thiếu | Xóa link đến R2; đổi theorem thành `n=n` |
| Non-vacuity | Init và tiền đề khả thi, nhánh được đi qua, mẫu chấp nhận và từ chối | Guard luôn false, trace không có timeout, generator loại mọi input |
| Assumption | Đối chiếu với deployment và source, nêu chủ sở hữu và cách kiểm | Giả định `reserved=0` hoặc “mạng không lỗi” |
| Negative controls | Runner độc lập thực thi đúng code lỗi và lành, kiểm fingerprint | Test chỉ import, mock sai vị trí hoặc lỗi build |
| Spec mutation | Giữ chuẩn bên ngoài cố định, làm yếu/tăng điều kiện, chạy witness/challenge | Bỏ reserved, cho phép thêm một POST, thu hẹp input |
| Model mutation | Chỉnh transition/atomicity, không đổi oracle; bắt bằng proof, trace hoặc coverage | Bỏ nhánh crash, luôn reject, gộp ACK với commit |
| Independent challenge | Workspace khác, reviewer có quyền phủ quyết, kiểm patch so chuẩn đã ký | Judge cho qua khi verifier bắt buộc fail, tự ký, worker sửa tests |
| Alignment | Model/binary/checker cùng version, projection đủ, driver qua entry point thật | Driver gọi lại model, lọc duplicate, chỉ so bước cuối |

Mỗi mutant khai báo kỳ vọng trước: `must_kill`, `known_equivalent` kèm biện minh độc lập hoặc `exploratory`. Không nhất thiết mọi chỉnh sửa spec đều tạo phản ví dụ; nếu cần quyết định nghĩa thì review. Không đánh tráo `invalid`, `unreached`, `timeout`, `survived`, `equivalent`. Mutation score cao không chứng minh đặc tả đủ mạnh.

## 5. X03 và E03 — thử toàn vòng đời ngoài hai pilot

Dùng feature mẫu **màn hình theo dõi job** trên dữ liệu giả. Tách X03 thành các PR độc lập theo bảng dưới; mỗi PR có guide theo nhu cầu, artifact kiểm được, đối chứng và test routing gần giống nhưng không áp dụng. Dùng lại workflow `feature`, `design-sprint`, `bugfix`, `refactor`, `design`, `lifecycle`; thêm bước custom khi thiếu, không tạo pipeline bắt buộc cho mọi thay đổi.

| Công việc | Artifact và cách chấm | Ca phải chặn hoặc chuyển người duyệt |
|---|---|---|
| Discovery, research, product | Brief, tác vụ chính, nguồn ngày/SHA, giả thuyết, giới hạn, PRD và acceptance IDs | Nguồn tự sinh, yêu cầu mâu thuẫn, tuyên bố nhu cầu không có dữ liệu |
| Kiến trúc, planning | ADR so lựa chọn, ranh giới owner, API, migration, DAG và dự toán theo lịch sử | Dependency cycle, thay đổi API thiếu consumer, không có đường quay lại |
| UX, design system | Flow tìm job → xem receipt → cần hỗ trợ, wireframe, tokens, prototype, loading/empty/error/offline | Không để nút resubmit cho unknown; kiểm bằng tương tác và số request, không chỉ pixel |
| Browser | Playwright thực trên viewport mobile/desktop pin font/locale/time, Tab/focus, reduced motion, axe + kiểm tay, screenshot baseline duyệt riêng | Che nút, focus trap, mất nhãn, contrast, thay baseline để hợp thức hóa lỗi. Không kết luận WCAG đầy đủ từ scanner |
| Coding, API, debugging | Regression đỏ/xanh, fixture OpenAPI, contract consumer/provider, test pagination, triage bằng trace | Bỏ field receipt, HTTP 200 nhưng nội dung sai, trùng job hoặc sai quyền đọc |
| Privacy, dependencies | Dữ liệu giả, sentinel redaction, least privilege, dependency manifest, SBOM và license | Secret trong log, truy cập ngoài fixture, thiếu NOTICE, artifact không rõ nguồn |
| Hiệu năng | Workload cố định, máy pin, warmup, p50/p95, bộ nhớ, sai số, ngưỡng đã duyệt trước | Cấy thêm I/O mỗi row; noise lớn báo inconclusive, không tự nới SLO |
| Review, tài liệu | Review theo cả yêu cầu và quy chuẩn, API examples chạy được, hướng dẫn khi job bị treo | CLI example không tồn tại, đánh đồng pending với rejected |
| Delivery, vận hành | Thử nâng schema và rollback trên bản sao, canary giả lập, log/metric/alert và incident drill | Bản cũ không đọc được, rollback nhân bản effect. Dừng, không tự deploy |
| Học lại, governance | Từ incident tạo case thu nhỏ, thêm vào corpus, duyệt thay đổi và kiểm lại phiên bản bị lỗi | Đổi oracle cùng patch không có duyệt. Không nhồi incident vào prompt mặc định |

Để thông qua: bảng `requirement → obligation → check → observation → disposition` đầy đủ cho scope đã duyệt, đủ critical controls, không có unresolved bắt buộc. Ghi riêng approval của con người với chất lượng UX, nghĩa nghiệp vụ và quyết định release.
