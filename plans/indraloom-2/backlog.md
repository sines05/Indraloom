# Backlog triển khai theo thứ tự phụ thuộc

Bản đọc của [backlog.json](backlog.json) · [Cách điều phối](README.md) · [Giao thức](protocol.md) · [Nghiệm thu](acceptance.md). Tên file mới là đích đề xuất, không phải yêu cầu tạo file rỗng. Mỗi task là một kết quả có thể review, có thể chia nhỏ PR, không phải cam kết thực hiện trong một phiên. Không chỉnh test để hợp thức hóa hành vi.

## 1.0.x — Khóa baseline, sửa lỗi tái hiện được

### B01 — Khóa đường cơ sở

- Cần trước: không. Điểm sửa/đích: `README.md`, `uv.lock`, `tests/test_governance.py`, `tests/test_integrate_hooks.py`, `tests/test_doctor.py`.
- Làm: Ghi revision, versions, OS và scope. Chạy lại test case 1.0.1 trên checkout sạch, chỉ sửa hồi quy tái hiện được, không làm lại các bản sửa có sẵn.
- Nghiệm thu: Sai report với chữ ký đúng bị bác; staged khác working tree chạy đúng index; pre-push nhiều ref; thiếu browser không được báo đã kiểm UI; fresh wheel đi qua smoke.

### B02 — Đối chứng đánh giá lịch sử

- Cần trước: B01. Điểm sửa/đích: `src/indraloom/eval_bench.py`, `tests/test_eval_bench.py`, `benchmarks/alpha_miner_historical`.
- Làm: Giữ dataset và arms cũ. Tách failed assertion đúng ID khỏi lỗi thu thập/dependency. Ghi fingerprint mong đợi cho oracle và probe, lưu mẫu số, phân tầng case thiếu test cũ, khóa dữ liệu theo digest.
- Nghiệm thu: Ca giả exit 2 do sai import không được tính bắt bug. Có thể khai báo oracle về API thiếu nếu có bằng chứng riêng, không tự loại hay nâng hạng. Báo raw claim và effective claim riêng; không chấm run lỗi như fix.

### B03 — Đóng băng compatibility suite

- Cần trước: B01. Điểm sửa/đích: `tests/compat`, `docs/runtime.md`, `.github/workflows/ci.yml`.
- Làm: Ghi JSON mẫu xóa thông tin nhạy cảm cho plan, run, lab, regression, handoff, MCP, eval; policy v1 không có assurance. Kiểm các command, default flags, schema, wheel/sdist và license trên matrix.
- Nghiệm thu: Render xong không đổi ngữ nghĩa v1, exit 0/1/2 cũ và không chạy tool khi đọc metadata. Có rollback procedure trước thay schema.

## 1.1 — Graph và phân tích chương trình

### F01 — Định nghĩa bản ghi và đồ thị

- Cần trước: B03. Điểm sửa/đích: `src/indraloom/assurance/records.py`, `schemas/assurance`, `tests/test_records.py`.
- Làm: Áp dụng wire contract trong protocol.md. Chuẩn hóa kiểu, đường dẫn, phiên bản, snapshot, typed edges, provenance; kiểm ID và dependency cycle. Dùng core.digest sau validate.
- Nghiệm thu: Cùng ngữ nghĩa cho cùng digest; hoán vị key không đổi, đổi order action thì đổi; NaN, duplicate key/id, tham chiếu rỗng, sai loại và self-approval bị bác.

### F02 — Lưu và vô hiệu hóa

- Cần trước: F01. Điểm sửa/đích: `src/indraloom/assurance/store.py`, `src/indraloom/core.py`, `tests/test_freshness.py`.
- Làm: File JSON riêng dưới run, ghi atomically; dùng index reverse edges tính stale theo input, producer/version/config/model/projection/assumptions. Tách file được duyệt và dữ liệu sinh tự động.
- Nghiệm thu: Sửa oracle, chuyển dependency, thay cfg hoặc xóa trace làm stale đúng downstream. Đọc nửa file, symlink thoát root hay cache không rõ nguồn không pass. Run không tự làm đổi subject.

### F03 — Analyzer protocol và Python pilot

- Cần trước: F01. Điểm sửa/đích: `src/indraloom/derive.py`, `src/indraloom/impact.py`, `src/indraloom/assurance/analyze.py`, `tests/test_analyze.py`.
- Làm: Tái dùng discovery file và AST; khai báo Analyzer protocol, hợp nhất fact, call site, symbol, import alias, handler, retry loop, state read/write, unresolved. Thêm provider ngoài qua JSON CLI opt-in không gọi khi inspect.
- Nghiệm thu: Fixture HTTP thật giả lập, fake.post, db alias, local save, dependency injection và dynamic import cho facts có line/span, resolution và warnings. Không import module đích; không gán success từ tên hàm.

### F04 — Control/data flow theo nhu cầu

- Cần trước: F03. Điểm sửa/đích: `src/indraloom/assurance/flow.py`, `tests/fixtures/flow`.
- Làm: Xây CFG mức hàm, cạnh exception, return/finally, vòng lặp/SCC, dominator/postdominator, def-use và PDG slice tối thiểu quanh side effect. Giới hạn call depth; đánh dấu unknown với context manager, alias hoặc async chưa mô hình hóa.
- Nghiệm thu: Đường timeout bỏ qua save, cleanup finally, loop retry, handler reraise có đường dẫn giải thích. Bị cắt budget hoặc không giải quyết được dispatch không trả no effect.

### F05 — Abstract interpretation có giới hạn

- Cần trước: F04. Điểm sửa/đích: `src/indraloom/assurance/domains.py`, `tests/test_domains.py`.
- Làm: Worklist theo CFG, interval/sign, nullable, constant, typestate và ownership; join, widening tại loop, unknown/top khi mất độ chính xác. Chỉ bật miền được kiểm cho cú pháp hỗ trợ.
- Nghiệm thu: Clamp 0..100, release thiếu nhánh và resource đóng hai lần. Đối chiếu bao phủ mọi kết quả cụ thể trên miền nhỏ; không suy ra chính xác cho float, call lạ hoặc reflection.

## 1.2 — Invariant Engineering và gate đầu tiên

### I01 — Nguồn ý định và khám phá invariant

- Cần trước: F02, F03. Điểm sửa/đích: `src/indraloom/assurance/discover.py`, `src/indraloom/derive.py`, `examples/assurance`.
- Làm: Nhập requirements có ID, snapshot API, incident, explicit examples, facts và bug-fix diff từ fixture Git cục bộ. Tạo hypothesis có nguồn, unknown, tác hại, witness và phương án kiểm chứng; lọc trùng nhưng giữ mâu thuẫn.
- Nghiệm thu: Có INV cho R1/R2 và Budget, mỗi candidate truy ngược được. Thiếu oracle hoặc nguồn xung đột → review. Không dùng code hiện tại làm chuẩn duy nhất.

### I02 — Lifecycle và phê duyệt

- Cần trước: I01. Điểm sửa/đích: `src/indraloom/assurance/lifecycle.py`, `src/indraloom/governance.py`, `tests/test_invariants.py`.
- Làm: Định nghĩa submit, review, reject, approve, supersede, expire. Tách claim chưa duyệt khỏi nghĩa vụ; lưu quyết định ngoài patch kèm người duyệt, digest, thời hạn và lý do. So diff semantic surface trước/sau.
- Nghiệm thu: Thêm assumption chính là kết luận, đổi <= thành < hoặc giảm phạm vi temporal phải yêu cầu duyệt lại. Sửa chỉ proof làm mất bằng chứng proof, không tự bác yêu cầu gốc.

### I03 — Risk assessment và chọn phương pháp

- Cần trước: I01, F04. Điểm sửa/đích: `src/indraloom/assurance/assess.py`, `src/indraloom/detect.py`, `src/indraloom/cli.py`.
- Làm: Kết hợp yêu cầu, impact, file, lịch sử, bằng chứng và effect. Quy tắc có phiên bản, deterministic union. In indraloom assess và invariants discover/list/show, không ghi mặc định.
- Nghiệm thu: Đổi README thường không kéo Lean; đổi policy trong Markdown không bị bỏ. Fake.post → cần phân giải chứ không xác nhận HTTP; unresolved nặng → tăng scope/review. Xem được lý do từng obligation.

### I04 — Dọc đầu tiên: plan → run → decide

- Cần trước: I02, I03. Điểm sửa/đích: `src/indraloom/config.py`, `src/indraloom/core.py`, `src/indraloom/workflow.py`, `src/indraloom/governance.py`, `tests/test_obligations.py`.
- Làm: Opt-in assurance; bind requirement → obligation → check hiện có → typed evidence. Dùng verified checkpoint và require_pass hiện có. Bắt đầu bằng Python driver, fault và negative control cho Recovery. Chưa bật adapter tương lai.
- Nghiệm thu: Thiếu nghĩa vụ dù pytest xanh → exit 2. Negative control sống → exit 1. Đúng witness, case ID, subject và scopes → 0. Giảm require trong PR không thay chuẩn phê duyệt. V1 không opt-in vẫn chạy.

## 1.3 — Quan sát động và mining

### T01 — Trace protocol và instrumentation

- Cần trước: F02. Điểm sửa/đích: `src/indraloom/assurance/trace.py`, `src/indraloom/process.py`, `tests/test_trace.py`.
- Làm: Định nghĩa event, adapter driver tường minh + optional OTel, sqlite tạm, fake transport, clock. Dùng sys.monitoring nếu có, hỗ trợ 3.11 không cần nó. Redact trước lưu.
- Nghiệm thu: Trace normal và timeout có thứ tự từng actor, correlation, causal links. Cấm ghi raw credential/SQL values/payload/PII. Truncated, hook không gắn, mất event hoặc sai fixture → inconclusive.

### T02 — Mining + historical feedback

- Cần trước: T01, I01. Điểm sửa/đích: `src/indraloom/assurance/mining.py`, `src/indraloom/regressions.py`, `src/indraloom/eval_bench.py`.
- Làm: Daikon-style templates: bounds, constant, pairwise, linear conservation, order, pre/post, no-op, uniqueness. Tách discovery/holdout; liên kết trace, tần suất, miền và phản ví dụ. Nhập bug history bằng ID, không rò hidden oracle.
- Nghiệm thu: Train chỉ limit=100 sinh conjecture; holdout limit=200 bác hằng, giữ candidate conservation. Không tự promote. Có cả đường refute → crystallize → replay.

### T03 — Đối chiếu tĩnh và động

- Cần trước: T01, I04. Điểm sửa/đích: `src/indraloom/assurance/effects.py`, `examples/assurance/recovery`, `tests/test_effects.py`.
- Làm: Gắn call site với sự kiện và điều kiện. Dùng exception/commit seam, kill subprocess tạm, hai worker có barrier. Phân biệt request, ACK, persisted, ambiguous, retry.
- Nghiệm thu: GET-only reconcile, lost ACK, partial results, owner conflict, process chết sau claim. Không thấy POST nhưng không có coverage → không pass; mất remote response không tự gán rejected.

## 1.4 — Agent tự khởi động đúng việc

### A01 — Bootstrap mỏng và handoff

- Cần trước: I03. Điểm sửa/đích: `src/indraloom/catalog.py`, `src/indraloom/handoff.py`, `src/indraloom/mcp.py`, `integrations/skills/indraloom`.
- Làm: Một instruction gắn qua integrate theo opt-in. Chỉ nạp guide cần thiết. Bổ sung MCP read-only assess và obligations; CLI write tách biệt. Chọn native/assisted/guided có lý do.
- Nghiệm thu: Không nạp 36 guide; thiếu budget yêu cầu tăng, không cắt gate. Kiểm cùng obligation IDs ở mọi mức. MCP không chạy project/subprocess analyzer lạ hay cấp duyệt.

### A02 — Workflow assurance và challenge độc lập

- Cần trước: A01, I04. Điểm sửa/đích: `src/indraloom/workflow.py`, `src/indraloom/delegation.py`, `src/indraloom/integrate.py`, `tests/test_assurance_flow.py`.
- Làm: Dùng DAG có sẵn: discover → challenge → review → author → verify; người viết không tự cấp quyền. Tách role worker/judge, snapshot và quyền. Stop/commit/push và CI đọc cùng decision. Trả bước kế và blocker.
- Nghiệm thu: Một yêu cầu refactor recovery sinh đúng packet không cần prompt dài. Interrupted run tiếp tục đúng checkpoint. Không giả lập host là host thật. Patch của worker không tự merge và không bỏ được điều kiện. Judge đồng ý nhưng verify_argv bắt buộc đã fail, hoặc verifier chạy trên bản sạch thay vì diff đề xuất → chặn.

### A03 — Vòng sửa theo phản ví dụ

- Cần trước: A02, T02. Điểm sửa/đích: `src/indraloom/lab.py`, `src/indraloom/regressions.py`, `src/indraloom/assurance/loop.py`.
- Làm: CEGIS-inspired: Agent đề xuất, verifier độc lập tìm counterexample, thu nhỏ, replay, cập nhật patch và chạy lại cả generator. Lưu attempt, giới hạn vòng/thời gian/chi phí, ngừng khi trùng hoặc scope đổi.
- Nghiệm thu: Lỗi x<17 → sửa cục bộ x<=17 thì corpus cũ xanh nhưng fuzz tìm 18. Timeout hoặc không tiến bộ trả unresolved; không công bố hội tụ/chứng minh từ sampling.

## 1.5 — Thách thức chất lượng đặc tả

### Q01 — Metamorphic testing

- Cần trước: I04, T01. Điểm sửa/đích: `src/indraloom/behavior.py`, `src/indraloom/assurance/relations.py`, `tests/test_relations.py`.
- Làm: Qua plugin trước, đăng ký kind khi có hai use case. Driver transform được duyệt sinh cặp input, kiểm precondition, thực thi, chuẩn hóa và kiểm quan hệ không dựa expected trực tiếp.
- Nghiệm thu: Sort bảo toàn hoán vị và idempotent nhưng sort luôn trả [] phải bị bắt. Recover 2 lần giữ quan sát durable và không tăng POST. Không đạt precondition nào hoặc transform identity toàn bộ → inconclusive.

### Q02 — Specification quality và SMT

- Cần trước: I04, F05. Điểm sửa/đích: `src/indraloom/formal.py`, `src/indraloom/calibration.py`, `tests/test_quality.py`.
- Làm: Tách định lý, precondition, assumption, postcondition và witness; dùng truy vấn SAT pre và I ∧ ¬R, yêu cầu R độc lập có cùng miền. Threat model, no-op baseline và coverage manifest. Tận dụng Z3; không đánh giá chuỗi tự do như công thức.
- Nghiệm thu: Loại hằng True trực tiếp, tiền đề x<0 với Nat, kết luận trùng giả thiết và invariant bỏ reserved qua challenge. SAT không đồng nghĩa reachable. Timeout/unknown không thành proof; kết quả chỉ xét fragment.

### Q03 — Mutation ma trận ba mục tiêu

- Cần trước: Q01, Q02, A02. Điểm sửa/đích: `src/indraloom/mutants.py`, `src/indraloom/calibration.py`, `tests/test_challenge.py`.
- Làm: Giữ oracle cố định, tạo/sử dụng mutant cho implementation, spec và model; kiểm từng clause. Red team có ngân sách đọc source + yêu cầu, không xem đáp án holdout. Lưu survivor và dissent.
- Nghiệm thu: Đổi >=, bỏ release, bỏ reserved, xóa nhánh timeout, loại POST khỏi observer. Baseline xanh, mutant sai đỏ đúng witness, đối chứng lân cận xanh. Lỗi compile, mutant tương đương hoặc chưa chạy phải hiện riêng, không cộng killed.

## 1.6 — Alignment kiểm tra từng chuyển trạng thái

### L01 — Giao thức alignment hai tiến trình

- Cần trước: T03, Q01. Điểm sửa/đích: `src/indraloom/assurance/alignment.py`, `src/indraloom/behavior.py`, `examples/assurance/budget`.
- Làm: Triển khai adapter từ protocol.md qua JSON stdin; khởi tạo sạch, so functional/state/effect theo prefix. Khai báo projection, normalizer, error taxonomy, seed và hash. Candidate gọi implementation thật, reference độc lập.
- Nghiệm thu: Hai bên cùng crash, empty, duplicate key, lệch step/type, sai initial state hoặc projection thiếu field không pass. Cùng state cuối nhưng sai ở giữa hoặc POST 2 lần phải fail đúng index.

### L02 — DRT và thu nhỏ phản ví dụ

- Cần trước: L01, Q03, A03. Điểm sửa/đích: `src/indraloom/hypotheses.py`, `src/indraloom/exploration.py`, `src/indraloom/regressions.py`, `src/indraloom/cli.py`.
- Làm: Sinh sequence xác định + ngẫu nhiên dùng chung seed, lịch, lỗi, đầu vào biên. Dùng Hypothesis hoặc delta debugging tối giản theo lớp sai khác. Lưu trace gốc + tối giản và replay trên snapshot mới.
- Nghiệm thu: Mismatch Budget ở bước hai, rút gọn còn chuỗi hợp lệ vẫn lệch đúng thuộc tính. Crystallize không ghi đè, replay corpus độc lập seed, sửa phải xanh cả replay và generation; báo rejected/inconclusive.

### L03 — Refinement và nondeterminism

- Cần trước: L02. Điểm sửa/đích: `src/indraloom/assurance/refinement.py`, `tests/test_refinement.py`.
- Làm: Mô hình set các hậu trạng thái theo prefix; existential xuyên suốt một run, không chọn rời từng bước. Khai báo stuttering, atomic observation, linearization và choices. Import ITF opt-in, versioned mapping.
- Nghiệm thu: A thắng hoặc B thắng đều hợp lệ; cả hai thắng hoặc nối hai nửa lịch không thể cùng xảy ra phải fail. Mất mapping, state budget cạn, không biết linearization → inconclusive. Không suy liveness từ trace hữu hạn.

## 1.7 — Lean, TLA+ và cầu nối implementation

### P01 — Lean authoring và proof receipt

- Cần trước: I04, Q02. Điểm sửa/đích: `src/indraloom/formal.py`, `src/indraloom/packs`, `examples/assurance/budget/model`.
- Làm: Agent tự viết Lean, dùng Lake/LSP khi cần. Pin Lean toolchain, dependencies, theorem name, declaration type, transitives và allowed axioms độc lập proof. Kiểm module được duyệt, không chỉ stdout, lưu diagnostics.
- Nghiệm thu: Chứng minh init, reserve, commit, release, retry và mọi fold của mô hình Budget. Thiếu tên, sai declaration, axiom ngoài danh sách, sorry, thêm tiền đề để thu hẹp miền chưa được duyệt hoặc chọn theorem không liên quan đều không đủ. Có log Lean thật, không chỉ mock.

### P02 — Cedar-style executable Lean reference

- Cần trước: L02, P01. Điểm sửa/đích: `src/indraloom/assurance/alignment.py`, `examples/assurance/budget`, `tests/test_lean_alignment.py`.
- Làm: Build executable bằng lake từ cùng definitions được chứng minh, hash closure và binary. Phân biệt model-only với claim triển khai. Tách adapter Python và observer, không dùng chung code quyết định.
- Nghiệm thu: Pin proof requirement khi dùng model để cấp bằng chứng. Phiên bản Lean khác, binary cũ, chạy lại với oracle sửa hoặc thiếu proof chặn alignment bắt buộc. Phát hiện Python buggy và Lean mutant; không tuyên bố proof Python.

### P03 — TLA+ Recovery và trace bridge

- Cần trước: T03, Q02, L01. Điểm sửa/đích: `src/indraloom/formal.py`, `src/indraloom/upstream.py`, `examples/assurance/recovery/model`.
- Làm: Đặc tả Init/Next, owner và durable receipt, response lost, restart, fairness và giới hạn. Ghi cfg, coverage, TLC mode, distinct states, queue và deadlock; ánh xạ source anchors + trace sang driver. Đánh giá Apalache và TLAPS riêng.
- Nghiệm thu: TLC thật trên 2 worker; sửa guard tạo counterexample, replay khớp trên mutant tương ứng. Guard không reachable, nhánh timeout biến mất, simulation sampled hoặc parser thiếu summary không tính exhaustive. Giải thích spurious trace trước khi refine.

## 1.8 — Đa ngôn ngữ, concurrency và các miền SDLC

### X01 — Controlled concurrency + fault campaigns

- Cần trước: L03, P03. Điểm sửa/đích: `src/indraloom/assurance/schedule.py`, `tests/test_schedules.py`, `examples/assurance/recovery`.
- Làm: Bộ lịch explicit yield points, virtual clock/network, SQLite tạm nhiều process; lưu order, random choices, crashes và fairness. So linearizable history ngắn với model qua adapter.
- Nghiệm thu: Phân biệt parallel jobs với interleaving thực. Hai process claim, commit bị ngắt, worker chết, timeout ngay trước/sau ACK; lịch nhỏ phát lại được; khi vượt bound không hứa liveness.

### X02 — Project thứ hai, ngôn ngữ thứ hai

- Cần trước: L03, P02. Điểm sửa/đích: `src/indraloom/impact.py`, `src/indraloom/doctor.py`, `examples/assurance/ports`, `tests/test_ports.py`.
- Làm: Python trước, sau đó cùng giao thức qua JS/TS hoặc Rust. Tree-sitter/typing adapter optional; xem lại precision so regex. Có một repo tiêu thụ ngoài fixture trước ổn định SDK.
- Nghiệm thu: Chạy cùng corpus qua hai implementation; large integers, Unicode, null, float, date/TZ và order có policy rõ. Tool thiếu → inconclusive. Không phải fork core để thêm driver.

### X03 — Design, API, performance, vận hành

- Cần trước: Q01, A02. Điểm sửa/đích: `src/indraloom/design.py`, `src/indraloom/journey.py`, `src/indraloom/packs`, `examples/assurance/design`.
- Làm: Liên kết brief → flow → token → browser → artifact → approval. Thêm contract API, load, privacy, migration và rollback theo risk profile ở acceptance.md. Dùng adapter có sẵn trước.
- Nghiệm thu: Kiểm keyboard và responsive thật, visual mutant fail, API contract lệch bị phát hiện, đo profile cố định và rollback thử trên dữ liệu giả. Không tự quyết định đẹp/đúng luật. Không deploy.

## 1.9 — Kiểm soát quyền và đo hiệu quả

### E01 — Trust boundary và phân phối

- Cần trước: I04, A02. Điểm sửa/đích: `src/indraloom/governance.py`, `src/indraloom/integrate.py`, `src/indraloom/process.py`, `.github/workflows`.
- Làm: Runner tin cậy tách khỏi PR. Pin policy, scripts, generators, reviewer, toolchain, oracle, normalizer và subject. Phân quyền build/execute/attest. Tối thiểu HMAC có explicit key source; thử export in-toto tùy chọn. Khóa commit và tuổi report theo policy; `requires` chỉ là discovery, job kiểm phải thực sự chạy.
- Nghiệm thu: Wrong signature/report/subject, unsigned downgrade, secret trong log, replay giữa phiên, skipped mandatory job, global tools sai phiên bản, sửa policy trong patch đều không xanh. Thử clean wheel và sdist không có checkout.

### E02 — Benchmark paired và ablation

- Cần trước: B02, Q03, L02. Điểm sửa/đích: `src/indraloom/eval_bench.py`, `src/indraloom/bench.py`, `benchmarks`, `docs/eval.md`.
- Làm: Tách calibration, training, held-out; cùng ngân sách, nhiều lần chạy, deterministic arm và A–E, ablate skill/analysis/DRT. Đánh giá task đúng và khả năng chặn sai riêng.
- Nghiệm thu: Không lộ đáp án, kiểm số case, timeout và false accept. Báo mẫu nhỏ, token tự khai và khoảng bất định. Không giả vờ benchmark live khi chưa được phép.

### E03 — Diễn tập release và migration

- Cần trước: E01, E02, X01, X02, X03. Điểm sửa/đích: `docs`, `.github/workflows`, `tests/compat`, `pyproject.toml`.
- Làm: Full regression đa OS, pin version, test migration v1→v2 và rollback, tài liệu tích hợp host, SBOM/license, đo chi phí lưu trace và context. Cài trên ít nhất hai repo với run log được phép.
- Nghiệm thu: Host chưa chạy ghi unverified. Không có mandatory unresolved, mutation survivor nghiêm trọng hay assurance downgrade. Công bố rõ portable subset và profile phụ thuộc OS/tooling.

## 2.0 — Release decision

### R01 — Quyết định phát hành

- Cần trước: E03. Điểm sửa/đích: `README.md`, `docs/architecture.md`, `CONTRIBUTING.md`, `THIRD_PARTY.md`.
- Làm: Đóng scope, migration guide, spec ổn định, changelog, evidence bundle, phản biện ngoài tác giả, tag và publish chỉ theo lệnh chủ sở hữu. Không tự tạo tag hoặc push.
- Nghiệm thu: Hai vertical slice chạy lại từ clean artifacts, mọi requirement có disposition được duyệt, rollback drill đạt. Nếu không đạt tiếp tục RC; không tự tăng version dựa trên checklist.
