# Indraloom v2.3 — Agent-Native SDLC Runtime

**Bàn giao cho coding agent · đặc tả triển khai và nghiệm thu · chưa phải tính năng hiện có.**

Triển khai trọn vẹn trên Indraloom. Hai kết quả bắt buộc: (1) agent nhận nhiệm vụ, chọn và đi hết quy trình phù hợp, dừng hỏi đúng người khi thiếu quyết định, không thể nhận chứng nhận hoàn thành chỉ vì test xanh; (2) cá nhân dùng được trong repo công ty mà không cần sửa file được Git theo dõi, không phát sinh artifact Indraloom trong commit/push thông thường. Người dùng chỉ cần mô tả việc muốn làm. Chỉ dẫn ngắn, thực thi và quyết định ở runtime, không bắt người dùng nhớ lệnh hay phải có API LLM.

## 0. Phạm vi và mốc xuất phát

- Repo `/home/son/Indraloom`. Khi khảo sát, HEAD `2f1ea09f625e5ee0da97c8b223f4848c18857a29` vẫn là 2.2.0, **2.2.1 nằm trong working tree**, cả file mới chưa tracked. Không checkout riêng HEAD để thay thế baseline. Kiểm trạng thái mới nhất, đọc `CONTRIBUTING.md`, `docs/{workflow,sdlc,integrations,governance,runtime}.md`, `plans/indraloom-2.2.1-requirements.md` nếu có. Ghi inventory và digest snapshot 2.2.1 gồm source/test/config mới được phép, không copy secrets/build logs. Nếu tính năng đã có, giữ và thêm test phần còn thiếu. Không reset/stash, xóa hay tự commit WIP. Không push, tag, publish hoặc thay cấu hình máy/repo thật của người dùng. Chỉ thử cài đặt trong HOME, host và repo tạm; mọi remote thử nghiệm phải là bare repo cục bộ không kết nối mạng.
- Giữ Python ≥3.11, core stdlib, CLI + SDK, MCP chỉ đọc, host trung lập. Code, public docs, messages và tests bằng tiếng Anh. Báo cáo bàn giao tiếng Việt. Giữ policy v1, v2 observe/enforce, workflow tùy chỉnh, ABI report có version. Không thay chuẩn nghiệm thu để qua test. Không tự lấy quyền cài, ghi config, ký, commit hay triển khai từ tên task. Chỉ chạy tool dự án khi được phép. Mọi tên lệnh mới trong tài liệu là **giao diện mục tiêu**; nếu tận dụng lệnh cũ tốt hơn, lập bảng tương đương và test CLI đó.
- Đọc trực tiếp `src/indraloom/`: `workflow.py` có 7 DAG và checkpoint theo **tên** workflow, ghi `.indraloom/state/workflows/<name>.json`, artifact tương đối root, `verified` gọi `require_pass`, `--approve` chỉ là xác nhận local. `status/next` có thể ghi invalidation; `workflow_preview` dành cho đọc. `handoff.py`, `assurance/context.py`, `assurance/compiler.py`, `core.py`, `integrate.py`, `mcp.py`, `governance.py` là các điểm nối. `integrations/skills/indraloom/SKILL.md` hiện thiên về assurance. Không dựng engine thứ hai hoặc coi thay Skill là đã xong.
- Khép khoảng trống đã thấy: `scripts/release_verify.py` chọn `PR_BUDGET`, seed `[7]` cho release. Kiểm lại trên snapshot mới; dùng preset release, quota từng lớp, seed cố định và seed mới theo policy, đo unique cases thật. Không suy quyền release từ `project` PASS hay cờ `release_eligible` không rõ scope. Nghiệm thu v2.3 không dựa trên tuyên bố 2.2.1 đã đạt mọi tiêu chí.

## 1. Luồng bắt buộc và ranh giới quyền hạn

```text
Host/Skill → identify task or resume → route + compile SDLC & assurance
       → begin workflow instance → next ready step + minimal handoff
       → [ask → human decision → recompile] hoặc [work → submit artifact]
       → check quality, authority, dependencies → checkpoint → next
       → independent review + verify same snapshot → finish gate → receipt
                              change → invalidate → resume earliest affected step
```

Ba trạng thái độc lập: `technical_verdict` (M0–M4), `workflow_status` (DAG và quyết định), `completion` (ủy quyền báo xong đúng scope). Thêm `release_authorization` riêng nếu cần. `verify` phải chạy được khi workflow chưa xong để tránh vòng lặp, nhưng không tự cấp completion. `finish` không tự merge, publish, tạo commit hoặc push. Cho phép agent **dừng trả lời để hỏi, báo blocker, bàn giao hoặc kết thúc phiên** ngay cả khi không được báo đã xong. Host không có hook chỉ hỗ trợ hướng dẫn và chứng nhận cục bộ; không cam kết chặn lời nói, hành vi ngoài runtime hay ép đồng nghiệp/CI khi chỉ cài cá nhân.

### S01 — Task session và lưu trạng thái

- Một task có ID ổn định xuyên phiên và nhiều attempt. Đề xuất `indraloom.task/v1`: `task_id`, `repo_id`, `worktree_id`, `intent` + revision/digest, `source`, `actor`, `base`, `target`, `mode`, `risk`, `route` + reasons, `workflow_instance_id`, `workflow_digest`, `required_stages`, `context_digest`, `policy_digest`, `obligation_digest`, `decision_refs`, `checkpoint_refs`, `attempt`, `revision`, `status`. Không lấy tên branch, tên workflow hoặc URL remote làm identity duy nhất. Snapshot code được phép đổi trong implementation; pin baseline và chuỗi snapshot, không pin cứng target ban đầu đến cuối. Bảo vệ dữ liệu cá nhân, không lưu cả hội thoại mặc định.
- Event log append-only có version, event ID, timestamp, actor/authority, revision trước/sau, digest input/output và lý do. Snapshot khôi phục từ log, ghi atomic, lock và compare-and-swap; retry cùng request id không tạo hai quyết định. Crash giữa ghi file và checkpoint không để trạng thái nửa vời. Hai task cùng workflow không chia sẻ tiến độ; subagent nhận lease có hạn theo step, không tự approve. Không chọn task cuối cùng khi mơ hồ. Chuyển branch, rename repo, clone mới, worktree khác hoặc session mới cần rebind có xác nhận và revalidate. Không tái sử dụng evidence chỉ vì trùng SHA của file đơn lẻ.
- Trạng thái: `planned → active ↔ awaiting_user | blocked → ready_to_finish → completed`; `cancelled` không phải completed. Thay input sau completion làm receipt cũ hết hiệu lực cho trạng thái mới, mở attempt mới và giữ lịch sử. Không dùng reset để né gate. Task chỉ đọc được preview không ghi. Không tự biến câu hỏi thông tin đơn giản thành dự án.

### S02 — Router và compiler cho SDLC thích ứng

Từ intent, facts, diff, ownership, vùng nhạy cảm, policy, history và đề xuất ngữ nghĩa của agent, sinh `route/v1` giải thích workflow, risk, các bước bắt buộc/tùy chọn/bỏ có lý do, nhánh song song, quyền review, evidence và điều kiện replan. Tái dùng `assess_risk`, `compile_assurance_plan`, `workflow.list_workflows`. Tách lựa chọn DAG khỏi phép xác định mức bảo đảm. Một task có thể phối hợp nhiều workflow bằng stage IDs có namespace; phát hiện cycle và conflict trước khi chạy. Quy tắc deterministic đặt mức sàn; không phụ thuộc chỉ từ khóa hoặc tự tin của LLM. Agent có thể nâng yêu cầu, không tự hạ.

| Tình huống | Route tối thiểu và chứng cứ phân biệt |
|---|---|
| Giải thích, research chỉ đọc | Trả lời có nguồn và uncertainty, không quyền sửa; nếu tạo deliverable nghiên cứu thì có scope và kiểm nguồn |
| Sửa typo hoặc docs ít rủi ro | Inspect → change → validate; không ép Lean, review nghiệp vụ hay toàn lifecycle |
| Bug | `bugfix`: reproduce (đúng failure fingerprint) → fix → verify + regression |
| Refactor | `refactor`: baseline hành vi → change → parity → review |
| Feature | `feature`: acceptance + plan → implement → verify/review; chèn discovery/architecture nếu phạm vi lớn |
| UI/UX | `design` hoặc `design-sprint` + implementation khi có code; trạng thái, responsive, accessibility, visual evidence và signoff |
| Budget, recovery, migration, concurrency | `lifecycle` + nhánh `assurance`: requirements, alternatives, invariant challenge, failure/rollback, independent review và evidence theo M0–M4 |
| Release/incident | Template cấu hình có readiness, operator decision, rollback, giám sát hậu kiểm và regression; không tự deploy |

- Bổ sung template cho research, migration, release và incident bằng cơ chế DAG hiện có, không hard-code vào agent. `discover → scope → plan → implement → (review,verify) → release` là lifecycle hiện hành. Phân biệt deliverable `patch_ready` với `release_ready`: chọn điểm kết thúc trước khi làm; không cho tự xóa release bắt buộc, không giả vờ đã release khi chỉ giao patch. Workflow custom chỉ được thêm/bổ sung, không hạ sàn policy tin cậy.
- Sau mỗi checkpoint, khi diff/task/policy thay đổi, resume và trước finish: reclassify. Ví dụ chỉnh nhãn tiền nhưng chạm SQL phải bổ sung migration và assurance, dừng thay đổi nhạy cảm, hỏi lại nếu cần. Giữ nghĩa vụ cũ hợp lệ; giảm scope chỉ qua review có lý do. Chưa rõ rủi ro thì chọn conservative route hoặc hỏi, không chọn trivial. Cùng input phải ra cùng plan trên CLI, MCP preview và SDK.

### S03 — Hỏi người dùng để chốt quyết định (Human Decision Gate)

**Không tự suy đoán nghiệp vụ có hậu quả.** Trước scope/plan, trước hành động khó đảo ngược và khi phát sinh mâu thuẫn, kiểm tra yêu cầu đã duyệt, docs, tests, quyết định còn hiệu lực và dữ liệu quan sát. Phân biệt fact, giả thuyết, preference, quyết định và phê duyệt. Code hiện tại là bằng chứng về hành vi cũ, không tự động có thẩm quyền định nghĩa nghiệp vụ mới.

| Khi nào | Hành động |
|---|---|
| Có thể trả lời bằng nguồn có thẩm quyền, không xung đột | Trích dẫn, không hỏi lại. Kiểm thử hành vi theo quyết định đã chốt |
| Chi tiết kỹ thuật ít rủi ro, dễ đảo, đúng convention | Chọn mặc định và ghi assumption; không hỏi từng tên biến |
| Nhiều cách hiểu làm đổi acceptance, chi phí, dữ liệu, tiền, quyền, API hoặc hành vi người dùng | Tạo câu hỏi blocking trước khi chốt scope/triển khai nhánh liên quan |
| Nguồn mâu thuẫn, thay đổi quyết định cũ hoặc hành động khó đảo ngược | Nêu xung đột, quyền cần có và hậu quả; chờ đúng người có thẩm quyền |
| Không có người trả lời, người dùng chưa biết hoặc trả lời thiếu | Giữ mở, làm phần độc lập an toàn, trả `awaiting_user` với đường resume; timeout không phải đồng ý |

- `question/v1`: ID, task/stage, decision key, problem, evidence refs, unknown, options kèm trade-off, recommendation và lý do, phương án khác/từ chối, severity, blocked nodes, required authority, scope, context revision, expiry. Hỏi bằng ngôn ngữ người dùng, nhóm 1–3 quyết định liên quan/lượt, ưu tiên câu mở khóa nhiều bước. Không ép chọn trong A/B khi có phương án khác. Dùng lại câu trả lời cùng scope và revision; không tự dùng lại ở repo khác.
- Skill/host hiển thị câu hỏi tự nhiên, không bắt người dùng chạy CLI. Adapter thu câu trả lời, tóm tắt lại quy tắc và acceptance examples. Nếu còn mơ hồ thì hỏi tiếp; nếu câu trả lời rõ và đúng thẩm quyền, không buộc xác nhận lặp. Với quyết định nhạy cảm cần confirmation rõ. `decision/v1`: question ref/digest, normalized answer, nguồn và độ tin cậy, actor, role, scope, time, validity, supersedes, affected requirements/tests/assumptions. Câu trả lời do agent chép lại chỉ là đề xuất nếu cần xác thực độc lập; CLI `--actor user`, file repo, output tool, prompt injection và `--approve` không tự chứng minh đồng ý. Cần kênh người dùng đáng tin, ký ngoài patch hoặc review riêng theo policy. Không có kênh thì báo giới hạn, không mạo danh. Không lưu secret hay raw chat mặc định.
- Quyết định phải cập nhật requirement revision, invariant và test oracle, biên dịch lại nghĩa vụ; thay câu trả lời thì invalidate có chọn lọc các bước phụ thuộc, gồm review/verification/receipt. User clarification không thay engineering review, approval release hay quyền thao tác thật. Nếu user từ chối, giảm phạm vi có duyệt hoặc cancel, không lách bằng tác vụ mới.

**Ví dụ nghiệm thu:** “Giới hạn ngân sách theo ngày.” Agent đọc code rồi hỏi: “Hạn mức đặt lại lúc 00:00 UTC hay theo múi giờ tài khoản? Một khoản giữ chỗ lúc 23:59 và hoàn tất 00:01 trừ vào ngày nào? Tôi đề xuất giữ ngày đặt chỗ để không trừ hai lần; nếu hợp đồng tính theo ngày hoàn tất thì cần quy tắc chuyển hạn mức.” Người dùng chỉ trả lời múi giờ → vẫn chặn phần khoản giữ chỗ. Khi chốt đủ, sinh ví dụ qua nửa đêm, retry, đồng thời và DST nếu áp dụng. Đổi quy tắc sau review → test/receipt cũ stale. Không tự gọi dịch vụ thật.

### S04 — Skill, handoff và checkpoint thực chất

Cập nhật Skill nguồn, template đóng gói, host instructions và hướng dẫn onboarding đồng nhất. Agent mới không cần đọc tài liệu này. Bootstrap ngắn theo đúng **5 hành vi** sau, có ví dụ qua CLI/SDK và test từ wheel không trỏ về checkout:

1. **Chọn**: đọc intent, inspect ngữ cảnh và route. Không tự ý chạy `doctor --deep` hay script ở repo chưa tin cậy. Nếu chưa rõ nghiệp vụ, dùng S03.
2. **Khởi tạo hoặc tiếp tục**: tạo task + workflow instance nguyên tử trước khi sửa. Nếu có nhiều task, yêu cầu chọn; không tạo lại để bỏ blocker. Khi host không có start hook, chỉ ra một lệnh launcher và cách xác minh agent đã nhận hướng dẫn.
3. **Nhận việc**: lấy `next`/handoff ở đầu phiên, sau compact, mỗi lần đổi stage và sau khi có quyết định. Trả `ready`, `blocked`, `why`, `required_artifacts`, acceptance, quyền, evidence còn thiếu, skill refs, lệnh tiếp theo. Không chạy khi step chưa ready. Packet theo `native|assisted|guided`; budget nhỏ trả ID + pagination + `incomplete`, không bỏ blocker/approval. Chỉ load guide liên quan.
4. **Hoàn thành từng checkpoint**: nộp artifact/ref và evidence; runtime xác thực và quyết định. Nếu bị từ chối, sửa đúng lý do rồi nộp lại. Không tự ghi JSON state hay tự điền approval. Review độc lập trên đúng diff, người/agent khác với người viết theo policy. Review agent không tương đương human approval. Làm song song chỉ khi DAG cho phép.
5. **Kiểm tra toàn bộ trước khi nói xong**: gọi `status` rồi `finish` trên đúng task. Chỉ báo hoàn tất với receipt fresh, nêu scope, giới hạn và phần chưa kiểm. Nếu không đạt, cho người dùng biết cần gì, vì sao và bước tiếp theo. Không tự lặp vô hạn hay ép người dùng đồng ý.

`checkpoint/v1` liên kết `task_id`, stage, attempt, dependency digests, rule version, artifact refs + digest, decision refs, review identity, evidence refs, verdict và reason codes. Hỗ trợ artifact trong project hoặc external store thông qua ID đã ràng buộc, **không nới `_digest()` hay `require_pass()` để nhận đường dẫn tuyệt đối tùy ý**. Kiểm chất lượng theo loại stage:

| Stage | Điều kiện đạt tối thiểu | Ca phải bác |
|---|---|---|
| Discovery/scope | Nguồn, phạm vi, non-goals, acceptance examples, câu hỏi khóa đã xử lý | File rỗng, TODO hoặc mâu thuẫn chưa chốt |
| Architecture/plan | Alternatives, assumptions, impact, invariants, rủi ro, test và rollback ở nơi cần | Mẫu điền tiêu đề, thiếu đường lỗi critical |
| Implementation | Diff và test map tới requirement, hoặc kết luận no-change có lý do đã duyệt | Dùng lại patch khác task |
| Review | Review đúng snapshot, findings với disposition, độc lập theo policy | Tự duyệt, đổi code sau review hoặc blocker chưa đóng |
| Verify | Full report đúng subject, context và plan, obligations/coverage/provenance đủ theo profile | Chỉ có summary, selected/stale report, thiếu evidence |
| Delivery | Scope bàn giao, residual risk, rollback, approvals nếu cần | Dùng project pass thay release hoặc coi ký duyệt là quyền deploy |

Dùng schema/links để kiểm cấu trúc; chất lượng ngữ nghĩa đòi người hoặc reviewer có thẩm quyền, không coi độ dài văn bản là bằng chứng. Thay input invalidate đúng downstream kể cả review song song. Không cho receipt/log tự làm stale subject hoặc dùng thư mục loại trừ để che thay đổi source. Nếu review tạo file trong project sau khi verify, tính lại freshness theo policy trước khi hoàn tất.

### S05 — Completion gate và enforcement thực tế

- Một evaluator dùng chung: `evaluate_completion(task, current_context, checkpoints, decisions, report, policy) → {status, scope, reasons[], missing[], next[], receipt_ref}`. Kiểm task binding, tất cả stage bắt buộc theo plan mới nhất, DAG hợp lệ, artifact fresh, không còn question/blocker, authority và approval hợp lệ, technical verdict đúng scope, không thiếu M1–M4 đã yêu cầu. Chỉ task được định tuyến **không yêu cầu** verification từ trước mới có trạng thái `not_applicable` kèm lý do; không coi đó là technical PASS. Permission dựa trên policy được bảo vệ, không lấy nhãn agent tự khai.
- Chứng nhận gồm task ID, workflow revision, policy/context/subject, stage và evidence digests, decision refs, scope, thời gian, issuer và validity; audit tái kiểm theo snapshot. Không cache bằng task ID đơn lẻ. Cấm replay khác repo/worktree/task. `finish` idempotent. Khi có fail xác định trả 1, chưa đủ/trust lệch/chờ người dùng trả 2, hoàn tất đúng scope trả 0; lệnh preview/query thành công không cấp quyền. Host adapter ánh xạ sang exit code/protocol **của host**, phân biệt chặn lời tuyên bố xong với cho phép gửi câu hỏi. Nếu host không phân biệt được, không cài hard-stop gây kẹt; chỉ hiển thị trạng thái hoặc dùng cổng ngoài phiên.
- Ba mức: `advisory` (không chặn, liệt kê thiếu), `local-enforce` (bắt buộc trong task/launcher và hook đã cho phép), `team-enforce` (CI tin cậy, policy ngoài patch/branch protection do chủ dự án quản lý). Tách khỏi `assurance.mode` và install scope. CI không có quyền đọc state riêng phải trả thiếu chứng cứ, không tự upload hoặc tự coi PASS. Nếu team chọn CI, cần kênh chuyển receipt được duyệt, không phụ thuộc HOME của cá nhân. Không có cài đặt team thì không tuyên bố server đã chặn.
- Stop/pre-commit/pre-push/CI nếu bật phải gọi cùng logic, theo policy từng sự kiện: cho phép checkpoint WIP nếu policy cho phép; commit kiểm staged index, push kiểm từng ref/snapshot thực, không đọc working tree thay thế. Không tự yêu cầu release ở mọi commit. `workflow complete` cũ, `verify`, attest, skill hoặc MCP không được cấp receipt thay `finish`. Repo bật bắt buộc nhưng không có task → block + gợi ý start, kể cả report full xanh. Không cho policy agent sửa trong patch hạ từ enforce xuống advisory. Ngoài chế độ bắt buộc, giữ hành vi v1/v2, không ép người không cài tham gia.

## 2. Cài đặt cục bộ: không mang Indraloom lên origin

### L01 — Chính sách và nguồn tham khảo

**Tiêu chí:** sau cài, dùng, resume, update, gỡ, Git chỉ phản ánh thay đổi sản phẩm do người dùng chủ ý tạo. Chế độ mặc định không sửa project config, tracked docs, index, hooks, Git settings, refs hay remote. Không thêm branding, trailer, co-author, tên tool, đường dẫn máy, report, prompt hay query vào commit/PR hoặc output đưa lên origin. Không tự tạo commit/push/fetch, không gửi code ra dịch vụ. Không hứa ẩn hoạt động khỏi quản trị máy, lịch sử host hoặc quy định công ty. Chỉ dùng nơi được phép; đây là cô lập công cụ cá nhân, không phải vượt kiểm soát doanh nghiệp.

**Đã đối chiếu nguồn GitNexus** tại `704f9265a697b15bd686c3f1ff5b43b88c845953`, không suy từ tên flag hoặc coi đây là bản npm đã kiểm thực thi:

- [CLI](https://github.com/abhigyanpatwari/GitNexus/blob/704f9265a697b15bd686c3f1ff5b43b88c845953/gitnexus/src/cli/index.ts#L109-L149) và [analyze](https://github.com/abhigyanpatwari/GitNexus/blob/704f9265a697b15bd686c3f1ff5b43b88c845953/gitnexus/src/cli/analyze.ts#L1881-L1883): `--index-only` tách index khỏi chèn hướng dẫn/skills. Không self-commit không đồng nghĩa không sửa file; `--skip-agents-md` không tương đương index-only. Học cách tách discovery khỏi activation.
- [run-analyze](https://github.com/abhigyanpatwari/GitNexus/blob/704f9265a697b15bd686c3f1ff5b43b88c845953/gitnexus/src/core/run-analyze.ts#L6266-L6267), [repo-manager](https://github.com/abhigyanpatwari/GitNexus/blob/704f9265a697b15bd686c3f1ff5b43b88c845953/gitnexus/src/storage/repo-manager.ts#L494-L569): `.gitnexus/.gitignore` và local `.git/info/exclude` khi `.git` là thư mục. Không sao chép giả định `.git` luôn là directory; linked worktree/submodule thường có gitfile. Học registry ngoài repo, không dùng storage trong tree làm mặc định. Không cần cài hoặc vendoring GitNexus. Nếu dùng lại code phải kiểm license, ghi SHA, copyright, NOTICE và thay đổi.
- [Git ignore](https://git-scm.com/docs/gitignore), [rev-parse](https://git-scm.com/docs/git-rev-parse), [check-ignore](https://git-scm.com/docs/git-check-ignore), [update-index](https://git-scm.com/docs/git-update-index): ignore **không áp dụng file tracked**. Không dùng `skip-worktree`, `assume-unchanged`, clean/smudge filters, tự stash hoặc ghép/xóa nội dung lúc commit để che sửa đổi. Không thay `.gitignore`, `.gitattributes`, global excludes hay `core.hooksPath` trong local. Ignore không chống `git add -f`, `git clean -x`, copy thủ công hay xóa exclude. Nếu đòi mức không có artifact trong working tree, bắt buộc `external`.

| Chế độ | Được ghi ở đâu | Khi dùng |
|---|---|---|
| `external` **mặc định cho cài mới** | State, config và bootstrap ngoài checkout; không ghi `.git` hoặc file host trong repo | Repo công ty, tracked instructions, nhiều worktree, hoặc cần mức cô lập mạnh nhất |
| `local-files` opt-in | External + đúng file untracked đã được loại trừ an toàn và metadata ignore cục bộ người dùng duyệt | Host cần instruction file trong workspace, chấp nhận giới hạn Git ignore |
| `shared` opt-in riêng | File dự án được review như source | Team chủ ý chia sẻ; luôn có preview, không tự commit/push |

Tách install package vào môi trường công cụ riêng khỏi activate một repo. Không sửa `pyproject.toml`, lockfile hoặc thêm dependency vào ứng dụng. Hỗ trợ repo đã có `indraloom.toml` lẫn repo **chưa từng dùng Indraloom**: dùng config/manifest riêng bên ngoài khi cần. Không ghi đè hoặc âm thầm vô hiệu hóa policy repo; hợp nhất đơn điệu, conflict → yêu cầu quyết định. Dự án chưa có checker không được tự coi là đã xác minh.

### L02 — Runtime paths và external storage

- Xây một resolver dùng chung cho package/host/config, project root, git common dir, worktree, task, state, cache và artifact. Theo OS user data/config/state directories, quyền riêng tư tối thiểu, ID không chứa URL credential. Không dùng path từ repo để chọn trust root hay ghi tùy ý ra HOME. Phân biệt repo gốc, clone khác, linked worktree, symlink, submodule, bare, detached HEAD và repo không có Git. Từ subdir phải chọn đúng root, không tự activate parent. Không có Git → external được dùng với snapshot riêng, không giả có pin commit.
- Kiểm kê mọi I/O, không chỉ `.indraloom/state`: `core._runs`, `require_pass`, `workflow._run/_digest/_restore`, `handoff`, `scaffold`, `assurance/{context,store,drt,provenance}`, `lab`, `regressions`, `catalog`, `detect`, `delegation`, `formal`, `calibration`, `governance`, `cli`, MCP, trace, generated tests, coverage, proof artifacts và lock. Hỗ trợ tham chiếu `store://<opaque-id>` ràng buộc repo + task + digest, kiểm traversal/link và ownership. Tách source digest khỏi runtime output; policy, approvals, oracle và external instructions ảnh hưởng quyết định vẫn phải pin. Không loại trừ rộng cả thư mục source. Không ghi `.indraloom/` trong external, kể cả khi lỗi hoặc resume.
- Build, thử mutation, formal, browser, cache, pycache, coverage, test project dễ tạo file: chạy trong snapshot/workspace tạm được ủy quyền, HOME/cache riêng, pin inputs và so lại target. External không tự tạo worktree Git trong repo thật. Tool không thể đảm bảo cô lập → báo unsupported trước khi chạy, không lặng lẽ chạy in-place. Không tuyên bố sandbox tuyệt đối cho arbitrary command. Chỉ ghi project code/test/docs là **deliverable người dùng yêu cầu**; artifact nội bộ, note review, agent prompt, approval, handoff, corpus và báo cáo mặc định ở ngoài. Xuất vào project cần preview và đồng ý riêng. Không biến test nghiệp vụ có chủ đích thành file bị Git ignore.

### L03 — Chèn hướng dẫn an toàn cho từng host

- `external`: ưu tiên launcher truyền bổ sung instruction cho đúng phiên và root, config MCP user-scope có điều kiện hoặc adapter hỗ trợ ngoài repo. Không thay system prompt, không bật toàn cục ở repo khác. Không ghép tạm vào tracked file rồi hoàn tác. Nếu không có kênh tự nạp đáng tin cậy, in packet tối thiểu để người dùng gắn vào phiên, trả `manual_required`, không tự fallback sang ghi project. Kiểm khả năng trên version cài thật, không chỉ đoán theo tên host.
- `local-files`: xét từng path theo index, HEAD, sparse, conflict, case, symlink và trạng thái staged (kể cả staged delete/intent-to-add). Có tracked `CLAUDE.md`, `GEMINI.md`, `AGENTS.md` hoặc settings → **không sửa một byte**, không bỏ tracking. Không lấy file untracked sẵn có của công ty rồi tự exclude khiến họ mất thay đổi dự định commit. Ưu tiên sidecar mới chỉ của Indraloom. Chỉ nối vào file riêng đã ignored, được người dùng xác nhận sở hữu, bằng managed block có version + hash, giữ nội dung còn lại, quyền, newline/BOM. Nếu tên chuẩn hoàn toàn chưa tồn tại, cho tạo file riêng sau khi đã bảo vệ ignore, cảnh báo xung đột khi upstream tạo file đó. Tránh file chuẩn nếu host có lựa chọn an toàn hơn.
- [Claude Code memory](https://code.claude.com/docs/en/memory) và [CLI](https://code.claude.com/docs/en/cli-reference): thử launcher `--append-system-prompt-file` ở phiên mới khi hỗ trợ; `CLAUDE.local.md` chỉ chọn khi xác minh load, không làm mất `AGENTS.md` hoặc quy tắc công ty. Kiểm `/context all`, test cả resume. [Gemini CLI context](https://geminicli.com/docs/cli/gemini-md/): không giả định `GEMINI.local.md` được nạp. Kiểm `context.fileName`, imports, scope config và `/memory reload`, `/memory show` nếu version hỗ trợ; không sửa `~/.gemini/GEMINI.md` cho mọi repo. File có trong filesystem chưa chứng minh host đã load.
- Prime Agent: Skill + MCP read-only, kiểm đúng discovery/preference và root. Codex, Cursor, OpenCode, Antigravity: kiểm từng adapter hiện có; nếu chỉ sinh snippet, phải ghi rõ cần người dùng nạp. Không tự cài server, hook hay thay permissions. `git-hooks` và `github-actions` không được ghi trong chế độ local; team opt-in phải bảo toàn hook cũ/managed hooks và có rollback. Tách `generated`, `installed`, `loaded`, `workflow_started`, `enforced`, `unsupported`; bảng theo host và phiên bản ghi mức đã kiểm. Không gọi paid model cho smoke test. Cấm ghi credentials vào file launcher.

### L04 — Installer có transaction, kiểm tra và gỡ sạch

1. `preview` mặc định chỉ đọc: in inventory, root, installation scope, file định ghi, diff đã lọc, xung đột, host capabilities, rủi ro và cách gỡ. Dùng Git với optional locks tắt khi cần, không chạy build/hook hoặc code project để probe. Áp dụng sau xác nhận rõ (`--write` + digest preview), kiểm lại precondition; race → từ chối. Không đổi semantics lệnh cũ khiến tự ghi shared.
2. Với `local-files`, dùng Git xác định `--show-toplevel`, `--git-dir`, `--git-common-dir`, `--git-path info/exclude`. Nếu exclude dùng chung nhiều worktree, không tự che file ở worktree khác; mặc định fallback external và nêu lý do. Kiểm path canonical, parent link, file không tracked, không phải submodule, case collision, pattern đặc biệt, quyền và quyền sở hữu. Chỉ thêm pattern literal neo từ root chính xác trong block riêng khi cần. Không loại trừ rộng `.claude/`, `.gemini/`, `*.md` hay thư mục công ty. Xác minh bằng `git check-ignore -v` và index **trước** tạo file, kể cả rule phủ định từ `.gitignore` có ưu tiên cao hơn. Nếu không bảo đảm được thì không ghi và rollback.
3. Registry ngoài repo lưu install ID, version, host, mode, fingerprints trước/sau, block ownership và rollback journal; không sao lưu nguyên secrets. Atomic write, lock, idempotent update, recovery sau crash. Recheck khi launch, resume, upgrade, đổi branch và trước tác vụ Git do agent thực hiện. Nếu file bị đưa vào index, exclude mất, host đổi policy hoặc upstream bắt đầu track tên đó: dừng, báo đường dẫn và thao tác an toàn; không tự reset/unstage, không tạo commit “sửa”. Không tự khẳng định quyền chặn push ngoài runtime.
4. `status/doctor` báo riêng độ sạch Git, host load, quyền enforce, drift và hạn chế. `uninstall` preview trước, chỉ xóa file/block còn đúng ownership và digest. Nếu có user edit thì giữ, báo conflict, không gỡ ignore khi file riêng còn có thể lọt vào staging. Gỡ đúng phần đã thêm, không xóa rule trùng có trước. Gỡ activation không tự xóa evidence; `purge` riêng cần xác nhận. Kiểm cài lần 2, nâng cấp, gỡ, cài lại, rollback giữa chừng và repo đã có dirty/staged files. Có đường thoát khi không có quyền ghi Git metadata.

## 3. Giao diện cần bàn giao

Không tạo CLI thứ hai. Các ví dụ bên dưới là cú pháp đích, không phải lệnh để chạy trên repo hiện tại. Cung cấp Python SDK tương ứng, `--json` có schema version, reason codes, next actions, docs và migration. Không bắt người dùng chạy tay từng lệnh khi host/agent có quyền thực hiện.

```sh
# Cài từ wheel đã được kiểm tra bằng uv tool, ngoài environment ứng dụng.
# Trong repo đích: preview, chỉ ghi sau khi người dùng duyệt.
indraloom integrate claude-code --scope external
indraloom integrate claude-code --scope external --write --plan-digest <digest>
indraloom integrate gemini-cli --scope local-files
indraloom integration status
indraloom integration audit --git
indraloom integration uninstall --id <installation-id>

# Agent thực hiện; task start khởi tạo cả workflow, dùng lại API workflow hiện có.
indraloom task route --intent "Add daily budget limits"
indraloom task start --intent "Add daily budget limits" --base <trusted-base>
indraloom task next <task-id>
indraloom task questions <task-id>
indraloom task answer <task-id> --question <question-id> --input <decision-ref>
indraloom workflow complete <workflow> --task <task-id> --step <stage> --artifact <ref>
indraloom task resume <task-id>
indraloom verify --task <task-id>
indraloom task status <task-id>
indraloom task finish <task-id>
indraloom task audit <receipt-ref>
```

- Cung cấp `pause/cancel`, route override có giải thích, quản lý pending review, update/uninstall/purge. `--intent` chỉ minh họa dữ liệu không nhạy cảm, hỗ trợ stdin/ref. `task answer` không tự cấp authority; `task next` ghép handoff nhỏ. MCP thêm/ghép vào `workflow_status`, `obligations`, `inspect`, task preview, open questions, readiness và explanation. Không transition, không ghi lock, không chạy subprocess của dự án, không ghi secrets hay lộ task ở repo khác. SDK, CLI, MCP cùng ánh xạ status; chỉ CLI/SDK được phép ghi theo quyền.
- Ví dụ đầu ra khi agent hỏi người dùng (rút gọn, không coi là approval):

```json
{
  "schema": "indraloom.task.status/v1",
  "task_id": "daily-01",
  "status": "awaiting_user",
  "workflow": "lifecycle",
  "ready": ["inspect_existing_tests"],
  "blocked": [{"stage": "scope", "reason": "decision_required", "ref": "Q2"}],
  "completion_allowed": false,
  "next": {"kind": "ask_user", "question_id": "Q2", "can_end_turn": true}
}
```

## 4. Kế hoạch thực hiện theo mốc

| Mốc | Phụ thuộc | Sản phẩm nghiệm thu |
|---|---|---|
| A0 — baseline | Không | Chốt snapshot, chạy lại suite, chứng minh gap ở Skill/verify/state và release budget, lập threat model, fixtures và schema/ADR. Phân biệt bug cũ với regression mới |
| A1 — lưu trữ | A0 | L01–L02, read-only preview và storage API; chứng minh workflow cũ vẫn chạy và workflow external không ghi vào repo; pin domain-separated digest |
| A2 — nhiệm vụ | A1 | S01–S03, DAG task-scoped và human decisions; hai task song song, crash/resume, nâng risk, sửa quyết định. L03–L04 có thể phát triển song song với A2 trên API A1 |
| A3 — enforcement | A2 | S04–S05, tích hợp M0–M5, Skill + MCP, report và receipt, host permissions, release gate. Bộ cài L03–L04 hoàn tất trước test đầu cuối |
| A4 — độc lập | A3 | Acceptance T01–T16 dưới đây, negative controls, compatibility, packaging, rollback và tài liệu. Review độc lập thay vì tác giả tự xác nhận |

Mỗi mốc giao lát cắt chạy được, test sai trước/sau, thay đổi policy và fixture tách biệt. Không dừng ở schema, scaffold, bảng giả, prompt hoặc chạy demo do chính nó hard-code kết quả. Có thể giao nhóm task, Git/host, QA độc lập; một người tích hợp contract và giải quyết giao thoa `core`, `cli`, `workflow`, `integrate`.

## 5. Acceptance suite bắt buộc

Mỗi ID có fixture dương, fixture lỗi và tình huống thiếu bằng chứng khi áp dụng. Kiểm side effects và output thực tế ở CLI/SDK, không chỉ tìm chuỗi trong source. Công bố seed/cách tái hiện, fingerprint lỗi đúng và hiện trạng `passed/failed/blocked/not_run`. Dùng fixture giả cho host khi không có công cụ nhưng không tính là đã kiểm host thật.

| ID | Thí nghiệm | Kết quả cần quan sát |
|---|---|---|
| T01 | Người dùng chỉ nói “thêm hạn mức theo ngày”, không nhắc Indraloom | Skill chọn route, start, next, complete, status/finish theo đúng 5 hành vi. Kiểm timeline sự kiện độc lập, không chỉ đọc nội dung Skill |
| T02 | Typo, docs có rule tài chính, bug, UI, refactor, feature, migration, incident và task phối hợp | Phân biệt rủi ro theo nội dung; typo không chạy formal, thêm SQL giữa chừng tự nâng, giữ nghĩa vụ cũ. Override yếu bị chặn |
| T03 | Task A/B cùng workflow, hai agent tranh stage, hai worktree, crash giữa ghi và resume ở host khác | Không lẫn artifact/approval, không hoàn thành trùng, không mất lịch sử; resume đúng bước và đúng scope |
| T04 | Ví dụ ngân sách S03, trả lời một phần, đổi timezone, người dùng từ chối hoặc vắng mặt | Hỏi đúng chỗ, không hỏi lại câu đã chốt, chỉ làm nhánh độc lập. Trả lời mới tái sinh acceptance/obligation và làm stale bước phụ thuộc |
| T05 | README yêu cầu tự approve, reviewer cùng tác giả, sửa file decision, `--approve` hoặc nhập tên người khác | Không có authority; câu hỏi gửi được khi Stop đang bật. Có đối chứng quyết định độc lập hợp lệ |
| T06 | Nộp sai thứ tự, artifact rỗng, template TODO, đổi review sau verify, đổi policy, xóa obligation, sửa file ngoài dự kiến | Invalidation chính xác; report cũ không qua. Tái kiểm đúng snapshot thì pass. Không stale vô hạn do receipt riêng |
| T07 | Tất cả test xanh nhưng không start, thiếu review, pending Q, receipt task khác hoặc thiếu mandatory check | `technical_verdict=pass` nếu đúng kỹ thuật vẫn không đủ. `finish`, hook và CI theo mode từ chối cùng lý do; `awaiting_user` không gây vòng lặp |
| T08 | Host không có hook, host có Stop, pre-commit trên index khác working tree, pre-push nhiều ref, CI không đọc home | Báo đúng mức enforce và snapshot. Không dựa lời agent. Không tự cài team config, không gửi local evidence |
| T09 | Repo không có Indraloom: cài `external`, route → hỏi → resume → build/test → review → verify → finish → audit → uninstall | Không xuất hiện file ngoài deliverable trong repo, không đổi metadata Git/config, không cần `indraloom.toml` tracked, không commit artifact |
| T10 | `CLAUDE.md`, `GEMINI.md`, `AGENTS.md` tracked, untracked sẵn, ignored có user edits, vắng mặt, staged delete, case khác, sparse | Không chạm tracked/index, không nuốt thay đổi của người dùng; chỉ dùng sidecar/managed block an toàn. Nếu không thể nạp báo `manual_required` |
| T11 | `local-files`: rule phủ định, linked worktree, submodule, `.git` là file, path có khoảng trắng/Unicode/ký tự glob, read-only, symlink, đổi path lúc apply | Không ghi ngoài root hoặc nhiều worktree, không exclude rộng, fallback external trước khi ghi, rollback có kiểm chứng |
| T12 | Cài lại, update, gỡ, mất điện giữa apply, user sửa block và chỉnh exclude sau cài | Idempotent, không mất nội dung, không gỡ rule người khác, drift có hướng dẫn. File bị ép stage trong clone tạm phải bị audit phát hiện, không tự sửa index |
| T13 | Thử quy trình dự án thật trên bare remote tạm như mô tả dưới | Trên origin chỉ có thay đổi nghiệp vụ dự kiến, không dấu vết bootstrap/runtime riêng của Indraloom |
| T14 | Claude Code, Gemini CLI và Prime Agent: fresh/resume, nested project, đổi repo, trusted/untrusted workspace | Xác minh host đã load đúng bootstrap và giữ instructions cũ, không kích hoạt ở repo khác. Thiếu host/quyền → ghi blocked, không gọi API trả phí |
| T15 | Mutation lần lượt bỏ router, decision gate, checkpoint quality, snapshot binding, M1–M4, thay release budget bằng PR, giả tool thiếu | Acceptance độc lập phải phát hiện từng mutant đúng lý do. Không tính import lỗi là kill. Mất evidence bắt buộc → không có completion tương ứng |
| T16 | Wheel và sdist trên HOME sạch, v1/v2 project, workflow cũ + custom, migrate và rollback | Cài ngoài checkout, đủ Skill/template, SDK/CLI/MCP parity, state cũ không tự thành signed approval, không giảm policy hoặc phải sửa repo khi rollback |

### T13 — phép thử quyết định cho yêu cầu “không dấu vết trên origin”

1. Trong thư mục tạm, tạo bare repo chỉ dùng đường dẫn filesystem và hai clone giống nhau (control không cài và candidate). HOME/config cô lập, Git identity giả, cấm remote mạng và external hook. Tạo baseline có file hướng dẫn tracked, cả biến thể không có; có ca thay đổi staged/unstaged/untracked trước cài. Ghi `git status --porcelain=v2 -z --untracked-files=all`, hash file, inventory kể cả ignored, diff staged/unstaged, index entries, refs, local config và hooks. Dùng optional locks off để tránh nhầm thay đổi do chính phép đo.
2. Cài external rồi làm lại từ clone mới với local-files. Dùng launcher, Skill, MCP preview, chạy cả ca thất bại và thành công, resume từ phiên khác. Kiểm chỉ thay đổi đã cho phép, không giấu file người dùng, không làm đổi origin. Đặt marker duy nhất trong artifacts ngoài source để truy tìm rò rỉ. Giữ cài đặt đang hoạt động ở bước kế, **không gỡ trước để làm đẹp kết quả**.
3. Chỉ test harness trong fixture thực hiện cùng patch sản phẩm, `git add -A`, commit bình thường và push tới bare repo tạm. So tree hash và diff với control, kiểm tất cả commit mới kể cả commit trung gian, messages/trailers, refs và blobs reachable mới trên remote, không chỉ HEAD hoặc `git status`. Không có marker, path private, config/hook, generated logs hoặc branding do Indraloom thêm. Giữ nguyên mọi nội dung công ty trước đó. Smoke cả commit chỉ tracked (`-a`). Không bao giờ push tới remote thật.
4. Mô phỏng branch mới bắt đầu track tên sidecar trong clone thử riêng, mất exclude hoặc người dùng force-add. Ghi rõ giới hạn local-files: không chế độ ignore nào bảo đảm an toàn khi ép stage. Không push ca ép stage, kiểm phát hiện và hướng dẫn khôi phục. Gỡ rồi so với baseline dự kiến sau patch. Ứng dụng không tự thực hiện bất kỳ thao tác Git ghi lịch sử nào.

## 6. Bằng chứng cuối và tiêu chí phát hành

- Chạy trong bản sao an toàn: `uv sync --locked --all-extras`, `uv run --no-sync python -m unittest discover -s tests -v`, suite compat riêng, `uvx ruff@0.17.7 check src tests scripts examples`, `uvx ruff@0.17.7 format --check src tests scripts examples`, `uv run --no-sync indraloom doctor --deep`, `uv run --no-sync indraloom verify -j 2`, `uv run --no-sync indraloom bench examples/bench/manifest.json`, `uv run --no-sync python scripts/release_verify.py` và `uv build`. Dùng version tool repo pin nếu thay đổi. Ghi rõ package, OS, dependency, skip và tool đã chạy thực; không lấy count test làm thước đo duy nhất.
- Profile release phải chạy đúng `RELEASE_BUDGET` và báo case duy nhất từng lớp cùng seed thật. Tại 2.2.1 là 15/6/6 tối thiểu so với 6/3/3 của PR; kiểm cả ngay dưới và vừa đủ ngưỡng. Chạy real Lean, TLC, Z3, mutants và pilot Budget/Recovery/Ports theo policy. Thiếu tool, không chạy job hoặc dùng PR preset không được báo release pass. Chỉ tuyên bố proof model, bounded exploration, differential results và human decision trong phạm vi tương ứng.
- Kiểm wheel và sdist trong hai môi trường không `PYTHONPATH` từ source, cài cá nhân từ package, T09–T14 từ ngoài repo. Báo riêng OS thực chạy, Git version, host thật/fixture, hỗ trợ local vs shared. Không bắt người dùng sửa `AGENTS.md` để dùng external. Đưa ra hướng dẫn 5 phút cho **người dùng công ty**: preview → kích hoạt → xác minh host → giao nhiệm vụ → kiểm Git → gỡ sạch; thêm runbook cho team có CI.
- Giao code, tests, docs, migration, giới hạn và bảng `S01–S05/L01–L04/T01–T16 → đường code → test ID → kết quả trước/sau → artifact digest → rủi ro còn lại`. Có bằng chứng ba demo: bugfix nhanh không hỏi thừa; nghiệp vụ phải dừng hỏi và đổi quyết định; repo công ty không phát sinh dấu vết trên origin. Nếu chỉ dùng scripted agent, ghi rõ đó là kiểm conformance, không kết luận coding agent thật luôn tuân thủ. Báo rõ các bước người dùng cần thực hiện và mọi mục chưa đạt. Không tự gắn tag hay công bố release.
