# Indraloom 1.0.x → 2.0 · Kế hoạch triển khai cho coding agent

**Kết quả cần đạt:** với một yêu cầu ngắn như “Refactor Simulation Recovery, giữ hành vi”, agent được hướng dẫn tự tìm bất biến, chọn phép kiểm, viết driver, mô hình hoặc proof khi cần. Indraloom phải chỉ được **điều gì bắt buộc, dựa vào đâu, đã kiểm trên phiên bản nào, còn thiếu gì** và chặn báo hoàn tất sai trong các luồng có thực thi policy. Không bắt người dùng nhắc từng bước. Không tuyên bố tự hiểu hết yêu cầu nghiệp vụ hoặc chứng minh mọi chương trình.

Đây là **kế hoạch**, không phải release hay tài liệu lệnh hiện hành. Điểm đối chiếu `3618cabcac217efd8a116ac68a3e52fd31d6f49d` (chuỗi phiên bản `1.0.1`, sau commit release `46a5318`, đã có historical eval). Các số 1.1–2.0 là mốc logic, không tự đổi package version theo từng task. Phạm vi là repo Indraloom; không thay đổi Alpha Miner. Tài liệu bàn giao này bằng tiếng Việt; mã, test, hướng dẫn public và thông báo của sản phẩm tiếp tục viết bằng tiếng Anh.

## Đưa cho agent khác

Có thể giao nguyên khối sau từ thư mục gốc. Agent không cần đọc toàn bộ danh mục nghiên cứu ngay khi bắt đầu.

```text
Triển khai đầy đủ plans/indraloom-2/README.md trong repo Indraloom, không dừng ở bản demo.
Đọc CONTRIBUTING.md, kiểm tra HEAD, git status và chênh lệch so baseline của kế hoạch.
Lấy backlog.json làm nguồn task, đi theo depends_on từ B01 đến R01. Đọc tài liệu
liên quan từng task, dùng lại code đã có. Kiểm tra thực tế trước khi coi task đã làm.
Mỗi thay đổi hành vi: nêu yêu cầu, viết đối chứng đỏ đúng nguyên nhân, triển khai,
kiểm lại ca đúng, ca sai và ca thiếu bằng chứng. Tách riêng thay đổi chuẩn nghiệm thu.
Không tự nới policy, sửa oracle, giả định hoặc projection để pass. Chủ động phân tích,
viết invariant, test, model và proof; dùng công cụ native. Đưa quyết định cần quyền
hoặc nghĩa nghiệp vụ chưa rõ cho reviewer, không tự phê duyệt. Khi bị chặn, ghi blocker,
làm tiếp task độc lập đã đủ điều kiện; không báo hoàn tất nếu còn yêu cầu bắt buộc.
Ghi ID, revision, bằng chứng, kết quả thực chạy, phần chưa kiểm và bước kế để resume.
Không dùng dữ liệu thật, credentials, dịch vụ trả phí hoặc publish/push khi chưa được phép.
```

## Đọc theo công việc

| Tài liệu | Dùng để làm gì |
|---|---|
| [Backlog 34 task](backlog.md) · [JSON](backlog.json) | ID, phụ thuộc, file bắt đầu, thay đổi và tiêu chí nghiệm thu |
| [Giao thức kỹ thuật](protocol.md) | Đồ thị claim, phân tích, risk routing, trace, alignment, bootstrap và quyết định |
| [Bộ tình huống nghiệm thu](acceptance.md) | 8 nhóm phép kiểm, Budget, Recovery, 8 cổng chống đặc tả yếu, UI và các công đoạn SDLC |
| [Đối chiếu Cedar và Quint](cedar-quint.md) | Đọc implementation upstream, chọn cơ chế, nhận diện giới hạn |
| [Đánh giá và phát hành](evaluation.md) | Lỗ hổng phép đo hiện tại, A–E, ablation, CI độc lập và rollback |
| [Nguồn và thư viện](sources.md) · [Đọc thẳng code](reading.md) | 10 repo gốc, 56 repo bổ sung và tài liệu chính thức, giấy phép, file tham khảo |
| [Bài báo](papers.md) · [Danh mục máy đọc](research.json) | 15 hướng nền tảng, 2 nghiên cứu về agent, case study và quyết định sơ bộ theo task |

## Đường cơ sở: dùng lại trước khi viết mới

Đối chiếu tĩnh mã và test tại SHA trên, **không** phải báo cáo test vừa chạy. Các đường dẫn Python dưới đây tính từ [src/indraloom](../../src/indraloom/). Số lượng ở snapshot: 36 capability trong 7 pack, **22** loại phép kiểm trong `config.KINDS`, 6 workflow dựng sẵn, 10 MCP tool chỉ đọc. Khi HEAD thay đổi, đếm lại và lưu khác biệt.

| Đã có | Còn thiếu / việc kế tiếp |
|---|---|
| `config.py`, `core.py`: v1, contracts, plan/run/decide, subject gồm file untracked, `require_pass` kiểm lại report | `decide` kiểm cấu trúc, không chứng thực tác giả hay semantic truth. Policy digest lấy checks + contracts, không bao toàn bộ logic workflow. F01–I04 thêm nghĩa vụ độc lập và closure |
| `detect.py`, `impact.py`, `derive.py`: stack, reverse imports Python/JS, AST và gợi ý boundary/fault | Chưa phải call graph đủ hay xác nhận tên `.post` là HTTP. F03–F05, I01 và T01–T03 tách fact, giả thuyết, quan sát, unknown |
| `formal.py`, `upstream.py`: TLC, Lean, Z3 và `vstack-anchors` cho write đã chọn | `tests/test_formal.py::test_forbid_trivial_lean` vẫn chấp nhận phản xạ `n=n`; anchor chỉ truy vết, không chứng minh semantics. Q02, P01–P03 kiểm mục tiêu, công cụ thật và alignment |
| `behavior.py`, `exploration.py`, `hypotheses.py`, `mutants.py`, `calibration.py`, `lab.py`, `regressions.py` | Dùng lại differential, stateful, fault, shrink, mutation, `crystallize`. Chưa có phép so bắt buộc hai process theo từng prefix và effect. Q01–L03 |
| `catalog.py`, `handoff.py`, `workflow.py`, `integrate.py`, `mcp.py`, `delegation.py` | Đã có ba mức hướng dẫn và bước `verified`. Phê duyệt local không phải danh tính. Judge chưa luôn bị ràng buộc bởi verifier và snapshot sạch có thể không có patch. A01–A03, E01 |
| `design.py`, `journey.py`, `packs/`, `bench.py`, `eval_bench.py` | Mở rộng kiểm luồng toàn sản phẩm, đo cost và fix độc lập. Không dùng status của runner thay tỷ lệ thành công. X03, B02 và E02 |

**Không làm lại bản sửa 1.0.1.** `cli.py`/`governance.py` đã đối chiếu attestation với đúng report; hook kiểm snapshot index và các commit tip đẩy lên; `doctor` biết `requires` của plugin và `--deep` thử screenshot Chromium. Chạy lại `tests/test_governance.py::test_attestation_cannot_validate_different_report`, `tests/test_integrate_hooks.py::test_pre_commit_verifies_git_index_not_working_tree`, `test_pre_push_verifies_committed_snapshot_not_working_tree`, `tests/test_doctor.py::test_plugin_requires_propagates_to_doctor_and_validates`, `test_doctor_deep_probe_states` và `uv sync --locked`. Các tên test là mốc tìm kiếm, không phải selector pytest đầy đủ. Bổ sung test khi thiếu. `hook stop` có thể scoped, artifact hook tạm có thể biến mất, `doctor` thấy binary chưa chứng minh tool chạy đúng. Không biến các tín hiệu này thành xác nhận phát hành.

## Cách tổ chức triển khai

**Không bắt đầu bằng cách cài 66 repo hoặc tạo hàng loạt class.** Dùng `plan → run → decide` hiện có. Mọi tool mới thử bằng JSON plugin trước, xử lý thiếu tool, zero-case, timeout và witness; nâng thành kind khi có nhu cầu dùng lại. Tách lõi stdlib và optional extras. CLI và Python SDK dùng cùng logic. MCP chỉ cho discovery/preview; hook và CI chỉ có quyền theo cấu hình của host. Không nhúng model bắt buộc. Agent tự viết và thử Lean/pytest/TLA+; runner độc lập chỉ kiểm lại bằng chứng cần cho quyết định. Không bọc mọi lệnh LSP.

| Mốc | Kết quả cho người dùng | Task |
|---|---|---|
| 1.0.x | Cài sạch, giữ tương thích, biết phép đo nào đáng tin | B01–B03 |
| 1.1 | Truy ngược fact tới source, tường minh chỗ chưa biết | F01–F05 |
| 1.2 | Câu yêu cầu → invariant có review → obligation → quyết định cho R1/R2 | I01–I04 |
| 1.3 | Thu trace có giới hạn, bác invariant học sai, phân biệt request/ACK/commit | T01–T03 |
| 1.4 | Tự hướng dẫn theo task, giao quyền đúng, sửa lại từ phản ví dụ | A01–A03 |
| 1.5 | Kiểm quan hệ và sức phân biệt của spec, model, test | Q01–Q03 |
| 1.6 | Đối chiếu implementation từng bước, shrink và replay, bất định | L01–L03 |
| 1.7 | Proof Lean gắn đúng model chạy được và TLC gắn protocol Recovery | P01–P03 |
| 1.8 | Lịch concurrent, cổng ngôn ngữ thứ hai và thử xuyên SDLC | X01–X03 |
| 1.9 | Quyền độc lập, thử nghiệm có đối chứng, migration và rollback | E01–E03 |
| 2.0 | Hồ sơ phát hành có thể kiểm lại, quyết định riêng của chủ sở hữu | R01 |

### Phiên đầu và đường thực thi ngắn nhất tới giá trị

1. **B01 trước.** Chụp revision và cây làm việc, đọc [hướng dẫn đóng góp](../../CONTRIBUTING.md), [README](../../README.md), [CI](../../.github/workflows/ci.yml) và [policy](../../indraloom.toml). Trên bản sao tạm của nguồn tin cậy chạy baseline. Nếu có refactor sau SHA gốc, map chức năng và test tương đương rồi cập nhật đường dẫn, không ghi đè thay đổi của người khác.
2. Cho B02 xử lý một ca giả `exit 2` song song với B03 khóa compatibility. Chốt F01 qua ADR ngắn và fixture đọc/ghi sai/đúng; F02 và F03 làm song song. Dựng fixture R1/R2 tự chứa, không chờ Lean. Khi có F03, làm F04; khi F02 và F03 xong làm I01. Tách nhánh I02 và I03 (cần thêm F04), hợp nhất ở I04. Đích đầu tiên: thiếu phép kiểm dù unit xanh vẫn bị chặn; bỏ nhả owner hoặc thêm POST phải fail; bản đúng có witness thì pass **đúng phạm vi**.
3. Đi tiếp các nhánh sẵn sàng trong `depends_on`, không chờ hết mốc nếu không cần. T01 có thể bắt đầu sau F02; F05 sau F04. Q02 mở P01, L01 mở P03. Từ A02 có thể bắt đầu E01 ngay, không chờ 1.9 để thiết kế quyền. **I04 chỉ là pilot trên fixture tin cậy; không enforce release thật trước E01.** L02 nối shrink với Budget; P02 buộc build proof và executable cùng nguồn. L03 + P03 mở X01; L03 + P02 mở X02. X03 chia PR theo bảng SDLC. E03 chỉ chạy sau đủ năm nhánh X01–X03 và E01–E02.
4. Tách người sửa và người giữ oracle. Khi nhiều worker, mỗi nhánh có workspace riêng, một người tích hợp `config.py`, `core.py`, `cli.py` và schema. Viết test contract trước thay giao diện. Chỉ review/merge diff sau khi replay trên **chính** snapshot dự kiến nhận. Nếu chỉ một agent, ghi rõ phần nào vẫn chờ người duyệt độc lập.

### Baseline tái tạo được

Các lệnh dưới là **lệnh hiện có** để agent triển khai chạy trên checkout tạm tin cậy, không phải bằng chứng đã chạy. Kiểm tra quyền tải dependency, chuẩn bị Chromium tương thích với Playwright theo [README](../../README.md); Node và Python theo CI. Không chạy installer toàn hệ thống, benchmark live hay commands của project lạ khi chưa được phép.

```sh
git status -sb
git rev-parse HEAD
uv sync --locked --all-extras
uv run --no-sync indraloom --json inspect
uv run --no-sync indraloom doctor --deep
uv run --no-sync indraloom --json plan
uv run --no-sync python -m unittest discover -s tests -v
uvx ruff check --config pyproject.toml src tests scripts examples
uvx ruff format --config pyproject.toml --check src tests scripts examples
uv run --no-sync indraloom verify -j 2
uv run --no-sync indraloom bench examples/bench/manifest.json
uv build
```

Cài từng wheel và sdist vào hai venv trống ngoài checkout, kiểm `indraloom --version`, `--json inspect`, `plan` và `verify` trên project mẫu cấu hình riêng có ca pass/fail/inconclusive, không để `PYTHONPATH` trỏ vào nguồn. Kiểm pack và license đi kèm. Khi thiếu tool ghi `blocked` ở profile tương ứng, không sửa lockfile tùy ý hay đổi test sang skip. Các lệnh `assess`, `invariants …`, kind `alignment` trong [protocol](protocol.md) **là đề xuất**, không nằm trong baseline.

### Bàn giao mỗi task và resume

`backlog.json` là kế hoạch gốc, không phải nhật ký thực thi. Nếu đổi phạm vi, sửa cả JSON và bản Markdown trong một review riêng. Ghi tiến độ trong tracker của dự án hoặc artifact ngoài cây đang kiểm để không tự làm đổi digest. Các trạng thái đề xuất: `planned → in_progress → review → accepted`, hoặc `blocked` kèm dependency, quyền hoặc tool thiếu; patch, policy hay evidence đổi thì revalidate. Mỗi task cần:

- ID, SHA/base và patch digest, owner, điều kiện đầu vào và assumption đã duyệt, file thay đổi, lý do chọn method, tiêu chí nghiệm thu so với kết quả.
- Lệnh tái tạo, version và scope; ca thất bại trước sửa và sau sửa, positive/negative/unknown, witness/count, report digest, giới hạn và counterexample nếu có. Không commit log sinh tự động hay thông tin nhạy cảm.
- Kiểm targeted rồi regression, tương thích v1, điểm rollback, hướng dẫn public khi đổi API, provenance khi tái sử dụng. Ghi việc chưa kiểm và next runnable IDs. Không chuyển `accepted` chỉ vì worker tự báo xong.

**Chỉ kết thúc khi R01 có đầy đủ bằng chứng.** Đủ 34 ô chưa chắc đủ chất lượng. Phải có hai pilot chạy lại được, thử sản phẩm ngoài pilot, đối chứng chống hạ chuẩn, báo cáo độc lập, hồ sơ migration/rollback và giới hạn công bố trung thực. Không hứa proof implementation từ proof model. Không tự tag, push, deploy hay publish.
