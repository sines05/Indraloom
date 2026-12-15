# Hợp đồng kỹ thuật đề xuất · F01–P03

**Chưa phải API đang có.** Tên và ví dụ dưới đây là điểm khởi đầu để viết test contract. ADR đầu tiên phải chốt định dạng, version và chính sách tương thích. Thuật ngữ: *subject* là đúng snapshot được đánh giá; *oracle* là quy tắc/nguồn độc lập xác định kết quả đúng; *witness* là quan sát cho thấy ca cần kiểm thực sự diễn ra. [Điểm vào](README.md) · [Việc triển khai](backlog.md) · [Bảng nghiệm thu](acceptance.md).

## 1. Ranh giới hệ thống

```text
intent + source snapshot + approved policy + fixture history
       │
       ├─ static analyzers ── possible facts, unresolved calls
       ├─ trace import ────── observed events + coverage limits
       └─ sources ─────────── mandate, acceptance examples, disputed readings
                                  ↓
             rule / human / coding agent proposes candidate claims
                                  ↓
    independent review → approved invariants + required challenges
                                  ↓
    plan → run native checks → evidence → decide → audit / held-out evaluation
                ↑                                  │
                └──── lab ← counterexample ←───────┘
```

Không tạo một Agent Runtime thứ hai. Analyzer tạo **dữ liệu**, không phát hành `pass`. Discoverer gợi ý; reasoner có thể là rule, người, agent hoặc solver. Generator viết draft; verifier chạy phép thử; challenger cố bác bỏ; alignment đối chiếu mô hình; evaluator thi hành policy độc lập. Có thể là hàm trong cùng một package, không cần chín service hay một class cho mỗi ô. CLI/SDK/MCP dùng chung evaluator. Không để LLM hay file Markdown ở đường phán quyết bắt buộc.

### Định dạng lưu và ranh giới ghi

- [config.py](../../src/indraloom/config.py) hiện chỉ nhận `version=1`, `checks`, `contracts`, `workflows`. `require` = ID check của contract, `needs` = thứ tự phụ thuộc check, `requires` = dependency môi trường. Không đổi ba nghĩa này. Bắt đầu bằng plugin và fixture. Khi native, đọc sidecar `assurance/manifest.json` **chỉ khi opt-in** qua cấu hình `version=2` có `[assurance] manifest = ...` (đặt `manifest` ở dòng riêng). Bản v1 tiếp tục chạy như cũ. Không âm thầm bật hoặc bỏ gate nếu sidecar mất. Reader phải bác schema lạ trước khi chạy.
- Đề xuất tách file đã duyệt `assurance/{requirements,invariants,oracles,models,projections,regressions}/` hoặc tham chiếu corpus hiện tại `.indraloom/regressions/` (được tính vào subject). Chỉ một bản chuẩn cho mỗi ca. Đề xuất chưa duyệt và trace thô dưới `.indraloom/lab/<id>/`; evidence đã chạy dưới `.indraloom/runs/<id>/`; không quét thư mục chứa log để tự chọn policy. Case review cần lưu lâu dài phải được promote có chủ đích. Không đặt oracle bắt buộc vào vùng bị `_inputs` bỏ qua.
- Tệp phải nằm trong root hoặc kho policy chỉ đọc đã định danh; chuẩn hóa đường dẫn tương đối POSIX, reject traversal/symlink vượt biên, biểu diễn path trùng do case folding và ID không duy nhất. JSON UTF-8, version, size/depth cap, không duplicate keys, NaN, Infinity hoặc tự đổi boolean thành số. Với số tiền dùng đơn vị nguyên có đơn vị rõ; số lớn qua JS dùng chuỗi thập phân được gắn kiểu. Dùng `core.digest` theo quy tắc v1, thêm domain/version cho v2. Sắp xếp map/set có ngữ nghĩa tập hợp, **không** sort trace hoặc array có thứ tự. Hash file từ bytes. Test vectors chung cho hai ngôn ngữ.
- Evidence là dữ liệu của từng attempt. Atomic publish + lock khi ghi chung. Không dùng report thiếu commit cuối, không ghi đè run cũ, không để log tự làm đổi subject. Tách `policy_digest` (manifest + file closure, nội dung thresholds, mappings, rule và quyết định duyệt liên quan), `subject_digest` (snapshot thực), `plan_digest`, `environment_digest` (toolchain, adapter, fixture, external model binary, seed, cờ không bí mật), `artifacts_digest`. Tham chiếu external phải có pin; không có thì không dùng lại. Không tạo vòng bằng cách nhúng hash của report vào chính đầu vào của nó. Xác nhận tree trước/sau chạy và tại audit. Digest ≠ tác giả tin cậy.

## 2. Bản ghi và đồ thị truy vết

Envelope đề xuất: `schema, type, id, revision, subject, producer {name, version}, source_refs[], body, links[]`. Digest tính trên envelope chuẩn hóa, ngoài trường digest/signature và metadata thời gian không mang nghĩa. `id` ổn định, mỗi thay đổi sinh revision bất biến; link ghim ID + revision/digest. `subject` của yêu cầu là domain hoặc version spec, không buộc viết lại requirement khi code đổi. Tách claim version khỏi proof file và lần build. Tham chiếu code dùng `{path, blob_sha256, symbol, start_line, end_line}`. Claim không có nguồn thì chỉ được draft.

| Type | Dữ liệu trong `body` | Ai được kết luận gì |
|---|---|---|
| `requirement` | text, origin, owner, acceptance examples, constraint, authority | Người có thẩm quyền duyệt ý nghĩa; code hiện tại không tự định nghĩa ý định |
| `fact` | kind, location, resolved targets, resolution, conditions, modality `syntactic/possible/observed`, scope, uncertainty | Analyzer/tracer, chỉ nói điều đã quan sát hoặc tính được |
| `hypothesis` | claim, supporting/contradicting facts, alternative, unknowns, strategy to disprove | Rule/agent đề xuất; confidence không cấp pass |
| `invariant` | category, severity, variables, transitions, predicate reference, assumptions, scope, excludes, harm, owner | Review độc lập chuyển candidate thành chuẩn, không thay requirement gốc |
| `obligation` | invariant hoặc risk ID, method, target, required check IDs, coverage, witness IDs, negative control, bound, deadline, policy rule, applicability | Planner tạo trước chạy, cả khi chưa có invariant hoàn chỉnh |
| `evidence` | obligation ID, attempt, target, tool/version, method, scope, expected vs executed IDs, coverage, valid count, discarded, assumptions, result, replay, log digests | Runner độc lập xác nhận phép kiểm cụ thể |
| `counterexample` | trace, original, minimized, first difference, cause, reproducibility, seed, generator version | Có thể bác một claim, chưa tự kết luận bên nào sai |
| `review/exception` | subject digest, reason, approver, authority, issue, expiry, residual risk, compensating checks | Ký riêng, không phải `--approve` local. Không biến exception thành pass kỹ thuật |
| `decision` | `pass/fail/inconclusive`, unmet obligations, reason codes, exceptions, scope, next actions | Tính lại được mà không cần LLM, không dựa vào tóm tắt của worker |

Các cạnh có hướng: `derived_from`, `governed_by`, `requires`, `checks`, `supports`, `contradicts`, `projects`, `supersedes`, `invalidates`. Cạnh phụ thuộc để tính freshness tạo DAG, cạnh phản biện ngược là tham chiếu tra cứu, không dùng đệ quy cấp thẩm quyền. Report hỏi được từ RQ đến INV, action, checker, evidence, disposition và quay về nguồn. Không cần graph database: index rebuild từ file.

Ví dụ **fragment** (ID cục bộ để minh họa, khi serialize phải ghim revision như trên):

```json
{
  "requirement":{"id":"REQ-R2","text":"Reconcile never submits new work","owner":"recovery-maintainers"},
  "fact":{"id":"F1","kind":"call","expression":"client.post","modality":"syntactic","resolution":"unresolved"},
  "hypothesis":{"id":"H1","claim":"Execution may cause a remote submission","derived_from":["F1"],"alternative":"fake client or audit event"},
  "invariant":{"id":"INV-R2","derived_from":["REQ-R2"],"category":"safety","severity":"critical","predicate":"delta_submit_attempts == 0","scope":"reconcile","assumptions":["all submission paths observed"],"excludes":["initial submit"]},
  "obligation":{"id":"O-R2-1","invariant":"INV-R2","target":"implementation","method":"fault","checks":["lost-ack"],"witnesses":["remote-accepted","response-lost","reconcile-entered","observer-active"],"min_count":1}
}
```

Vòng đời nội dung: `proposed → reviewed → approved → superseded/retired`, hoặc `rejected` có lý do. Assurance là trục riêng: `unassessed → formalized (nếu cần) → challenged → checked → aligned (nếu cần) → active`; luôn có thể chuyển `stale`, `refuted` hoặc `blocked`. Không dùng một flag `verified` chung cho mọi invariant. Đổi proof body yêu cầu build và check mới; đổi predicate, assumption, capability của observer, semantics, domain, bound, exception hoặc API phải re-review phần liên quan. Không lấy lại trạng thái active từ timestamp. Mọi phiên cũ giữ lại để audit.

## 3. Analyzer và risk selection

Giao diện internal (pseudo): `analyze(snapshot, roots, limits) → {facts[], unresolved[], coverage, diagnostics}`; `discover(requirements, facts, traces, history) → candidates[]`; `assess(policy, impact, candidates, existing) → obligations[]`; `decide` hiện có được mở rộng, không thay thế. Chỉ analyzer native đọc file không thực thi mới chạy trong read-only; adapter ngoài qua process có quyền rõ ràng, output phải validate, không parse natural language thành lệnh. Tên, đoạn code và path có thể chứa prompt injection: coi là dữ liệu.

| Tín hiệu | Sự kiện có thể xác định | Câu hỏi tiếp và đối chứng |
|---|---|---|
| `.post`, `.send`, higher-order callback, API client | Call + span; alias/type/import có thể dẫn tới HTTP | Fake client? Request có được gửi? Mất response sau ACK? Kiểm request và effect riêng |
| `.save`, `execute`, `with`, `commit`, rollback | Đường gọi, constant SQL có thể parse, cạnh exception | SELECT không phải write, tên `save` chưa đủ. So transaction log và state trước/sau tại seam |
| Recursive call/loop/decorator sau timeout | SCC và đường điều khiển có thể lặp, branch guard | Có bound, backoff, idempotency key, guard persisted? Loop bình thường không phải retry |
| Checkpoint read/reopen/owner/lock | Def-use của ID, acquire/release, cleanup path và branch | Restart có qua commit không? Ranh giới `finally` khác SIGKILL. Thử 2 owner và owner cũ |
| `await`, task spawn, yield, aliases | Điểm đổi lượt và tài nguyên chia sẻ có thể có | Đo schedule với barrier; không suy race từ `await` đơn lẻ |

Độ phân giải: `explicit`, `resolved` kèm chuỗi đích, `ambiguous`, `unresolved`. Giới hạn có khai báo: số file, depth, node, elapsed, trace events, bytes. Nếu cắt bớt, schema lạ hoặc parse thiếu, trả lý do cụ thể, mở rộng kiểm tra hoặc yêu cầu review. Chỉ báo “không thấy trong phạm vi S”, không báo “không tồn tại” từ trace/vùng thiếu. Khi static và runtime mâu thuẫn, giữ cả hai và tạo nghĩa vụ triage.

Chính sách đề xuất là hợp đơn điệu: baseline đã duyệt ∪ rủi ro thay đổi và dependents ∪ obligations theo claim ∪ lịch sử liên quan ∪ yêu cầu bổ sung từ agent. Không cho agent trừ nghĩa vụ. Classifier không dùng mỗi keyword hay điểm số. Nếu có rule cạnh tranh, yêu cầu mạnh hơn hoặc union. Bắt đầu `observe` (report, không đổi verdict); nâng `enforce` từng domain sau calibration và review. Bật enforce phải được pin ngoài patch; xóa config, hạ mode hay xuất hiện provider lạ phải chặn. `lab` không dùng làm bằng chứng merge.

| Change | Bắt buộc tối thiểu ngoài baseline nếu bật domain | Chỉ thêm khi có lý do |
|---|---|---|
| Văn bản thuần | Link/schema/example | Prompt, resource hoặc policy có ảnh hưởng runtime chuyển sang domain tương ứng |
| Pure logic, boundary | Ví dụ có đáp án, property, mutant mục tiêu | SMT/Lean khi luật ổn định và giá trị cao |
| Refactor/migration | Cũ/mới, đối chứng lỗi đã biết, trạng thái + effects | Model độc lập nếu bản nền cũng sai |
| External effect + retry/persistence | Safety, fault points, no-op/idempotency, stateful, calibration, review unknown | TLC nếu protocol/ownership thay đổi; alignment nếu cam kết hành vi model |
| Concurrent state machine | Điều kiện khởi tạo, reachable, safety/liveness, schedule replay, negative guard | TLAPS hoặc Lean nếu cần mệnh đề tổng quát |
| UI/UX | Brief, keyboard flow, breakpoints, screenshot + thẩm định | Design token, axe, hiệu năng theo scope |
| Checker/generator/policy | Chạy bộ phá verifier và đánh giá theo chuẩn cũ lẫn mới | Duyệt độc lập trước khi thay tiêu chuẩn |

## 4. Trace và hợp đồng đối chiếu

Một case cung cấp cùng trạng thái ban đầu, sequence, lựa chọn bất định và mốc fault cho cả hai process. Không truyền đáp án vào candidate. Mỗi side xuất initial observation và một observation cho mỗi action theo ID; không dùng `zip` bỏ suffix. Giao thức pilot: một request JSON trên stdin, một JSON stdout, chẩn đoán stderr. Exit process 0 chỉ là transport. Khởi tạo riêng từng phía, cùng seed/clock, giữ DB qua restart nội bộ một case, xóa fixture giữa các case. Cấm chia sẻ hàm quyết định giữa reference và implementation.

```json
{"schema":1,"case_id":"double-reserve","seed":7,"initial":{"limit":100,"used":20,"reserved":30},"actions":[{"id":"a1","op":"reserve","amount":40},{"id":"a2","op":"reserve","amount":20}],"schedule":[],"faults":[]}
```

```json
{"schema":1,"case_id":"double-reserve","initial":{"limit":100,"used":20,"reserved":30},"observations":[{"id":"a1","accepted":true,"state":{"limit":100,"used":20,"reserved":70},"effects":[]},{"id":"a2","accepted":false,"state":{"limit":100,"used":20,"reserved":70},"effects":[]}]}
```

Driver gọi API thật, chỉ decode/encode, setup và observe. Observer tin cậy đo ledger DB và fake remote riêng với event worker tự báo. Bản ghi event tối thiểu `case_id, action_id, actor, seq, causal_parent, kind, operation_id, phase, sanitized_attributes`. Dùng monotonic time tương đối khi cần; không áp đặt total order theo wall clock. Vocabulary: FunctionEnter/Exit, StateRead/Write, HttpRequest/Response, DbRead/Write, TransactionBegin/Commit/Rollback, FileWrite, LockAcquire/Release, TaskSpawn, Exception, Timeout, Restart. Mặc định allowlist metadata, không payload/SQL/raw ID/secrets; kiểm sentinel trước khi lưu và trước khi đưa vào agent, kể cả stderr.

- Projection `α` chọn *bắt buộc* field và quy tắc normalize theo hợp đồng trước run. UUID/timestamp chỉ được map nếu quan hệ bằng nhau và thứ tự cần thiết còn giữ. Không drop `accepted`, owner hoặc effects khi kiểm các thuộc tính đó. Missing khác null. Giữ raw **đã khử nhạy cảm** và projected, định danh normalizer. Tolerance phải có lý do, đường dẫn chính xác, case và hạn; không áp tolerance cho ID hoặc số lần submit. Cả hai crash ≠ match. Loại đầu vào không hợp lệ theo tiền điều kiện trước chạy; kiểm riêng hành vi reject nếu thuộc spec.
- Deterministic: so init và mỗi `α(step_I(s,a))` với `step_M(α(s),a)`, đồng thời output, error và effects. Side effect có thứ tự hay multiset do hợp đồng định nghĩa; đếm duplicate. Với nondeterminism, giữ tập các **prefix còn hợp lệ** từ init, mở rộng đúng action/choice, lọc theo observation, hết tập đầy đủ → mismatch. Nếu pruned do giới hạn hoặc thiếu mapping → unknown. Cho stutter chỉ khi được khai báo và không che side effect. Một trace hữu hạn không chứng minh liveness hay refinement tổng quát.
- Báo `generated = rejected_precondition + skipped + started`, `started = matched + mismatched + inconclusive`, `compared = matched + mismatched`; mỗi case một kết cục, phân biệt với số step/witness và phần thiếu. Điều kiện tối thiểu trên **đã so**, không trên số đã sinh. Ghi `first_divergence {index,action_id,path,expected,actual}`, replay ID, original/minimized, seed và phiên bản. Thu nhỏ phải giữ origin, causal order, fault trigger và loại sai khác; báo không tái hiện nếu flaky. Nếu thấy mismatch, chưa mặc định model luôn đúng. Đối chiếu requirement độc lập và có thể refine abstraction thay vì sửa code.

## 5. Agent activation và quyết định

Đề xuất, **chưa chạy được ở HEAD**: `assess --task ... --base <sha>`, `invariants discover/list/show`, `invariants propose/review/challenge`, `invariants formalize --backend lean|tlc`, `invariants verify`, `alignment` là check kind. `formalize` chuẩn bị packet và skeleton chứ không tự gọi LLM. Các lệnh ghi đòi đích rõ ràng, preview trước, không tự ký; không có quyền publish. `invariants verify` ủy quyền `core.run`, không tạo verdict thứ hai. Kiểm đếm command bằng help tests trước khi viết quickstart.

**Bootstrap mẫu cho host opt-in** (không tự sửa system prompt): “Khi thay đổi hành vi, đọc assessment và nghĩa vụ liên quan trước khi viết. Đối chiếu yêu cầu với source, đề xuất invariant và assumption, chọn phép kiểm yếu nhất đủ phân biệt lỗi. Không tự hạ chuẩn. Dùng tool native tùy ý. Trước khi báo xong chạy policy, báo phản ví dụ, phần chưa chứng minh và việc cần người duyệt.” Host không cho hook: CLI và CI vẫn là đường chuẩn. Không gán quyền bằng prompt.

Packet chỉ gồm objective, change scope, facts + unresolved, mandatory obligations, acceptance + prohibited shortcuts, allowed tools, previous failure và next action, con trỏ log. Native chỉ metadata; assisted thêm hướng dẫn; guided thêm recipe và fixture. Không cắt mất nghĩa vụ để đủ budget. Khi không đủ trả đường dẫn phân trang và cờ `incomplete`, không tự cấp pass. So ngân sách byte với token host thực đo. Role author/challenger/verifier/approver khác nhau về quyền và workspace, không chỉ tên agent.

Mỗi nghĩa vụ có thể là phép AND của nhiều bằng chứng. Nếu có lựa chọn thay thế, policy phải khai báo tập tương đương trước và giải thích phạm vi; test hữu hạn không thay proof. Có lỗi hành vi hoặc đối chứng sống theo policy → `fail`/1. Thiếu dữ liệu, tool lỗi, timeout, check rỗng, assumption chưa duyệt, thiếu witness, proof sai mục tiêu, trace không đối chiếu được, signature không đúng → chặn, `inconclusive`/2 nếu chưa có fail. `review_required` là reason/disposition, không thêm exit code. Cả hai cùng xảy ra: trả 1, giữ danh sách thiếu. `pass`/0 cho gate khi đủ evidence đúng scope. Không làm thay đổi tùy tiện cách các adapter v1 báo lỗi compiler; lưu raw kết quả và classification tách biệt. Lệnh đọc/list thành công không phải gate. `allowed_with_exception` là quyền phát hành riêng, không chuyển evidence chưa đạt thành `pass`; mặc định không waiver với nghĩa vụ critical.
