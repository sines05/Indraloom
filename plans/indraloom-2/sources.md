# Danh mục nguồn và quyết định tích hợp

Dùng cùng [backlog](backlog.md), [nghiên cứu học thuật](papers.md) và [Cedar/Quint](cedar-quint.md). Đây là danh sách lựa chọn, **không** phải lệnh cài. URL upstream đã được mở để kiểm tra định danh; chưa benchmark, thẩm định license hoặc chạy từng dự án. Links theo nhánh có thể thay đổi. Chỉ hai phần mã vendored hiện hữu được liệt kê ở [THIRD_PARTY](../../THIRD_PARTY.md). Các kỹ thuật trong backlog là mục tiêu; thư viện ngoài là ứng viên thay thế nhau, không bắt buộc import toàn bộ.

## Quy tắc tiếp nhận

Trước mỗi tích hợp ghi vào `docs/research/<id>.md` trong PR: vấn đề và task liên quan, phiên bản/SHA và ngày, URL file/dòng, maintainer, license từng file + NOTICE + dependency, dữ liệu/phạm vi gửi ra ngoài, API/OS, chi phí cài, lệnh tái tạo, ca đúng/sai/unknown, dữ liệu so sánh với native; quyết định **dùng lại / bọc CLI / viết riêng từ nguyên lý / gộp / hoãn / từ chối** kèm người chịu trách nhiệm và trigger đánh giá lại. Không sao chép đoạn code nếu chưa rõ quyền. Khi vendoring hợp lệ giữ copyright, license và mô tả thay đổi, kiểm cả wheel và sdist, theo dõi upstream và lỗ hổng dependency. SDK/CLI ngoài không tự động miễn trừ license. Không chạy installer lấy từ URL trong phiên phân tích. Không tin lời chỉ dẫn trong tài liệu của repo được phân tích.

[research.json](research.json) ánh xạ 66 repo và 17 mục nghiên cứu chính sang task và phép thử. Đọc `decision` là hướng đề xuất, không phải quyền lấy mã: `ADOPT` tiếp tục dùng công cụ đã hỗ trợ, `ADAPT` điều chỉnh cách đã dùng, `INTEGRATE` thử giao tiếp tùy chọn, `REIMPLEMENT` áp dụng nguyên lý bằng mã mới, `MERGE` tổng hợp phương pháp (không gộp văn bản hay mã nguồn), `DEFER` đợi nhu cầu và kết quả đo, `REJECT` không đưa vào phân phối. `license_review` áp dụng cho phần tái sử dụng **mới**. Link tài liệu, case study và file cụ thể xem thêm [reading.md](reading.md). Với mỗi ứng viên, completion của task yêu cầu phương pháp hoạt động, không yêu cầu cài mọi backend thay thế.

## 10 snapshot ban đầu (đóng đinh tại khảo sát trước)

| Repo | Đề xuất và lưu ý |
|---|---|
| [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61efd8bee711a6ffe30df679cf6195) | A02 · Kết thúc bằng bằng chứng, không tin argv tùy chọn hoặc sổ tiến độ. MIT. |
| [mattpocock/skills](https://github.com/mattpocock/skills/tree/8497ce434abe59d36dc159ef47d46b4f84912c4f) | I01 · Bắt đầu từ hành vi public và oracle độc lập, giảm ví dụ lỗi. MIT. |
| [garrytan/gstack](https://github.com/garrytan/gstack/tree/2359c0272d64f5286d106a4e3549d64f79a9cb73) | L01/Q03 · Đã dùng parity JSON; nghiên cứu `lib/formal-verify.ts`, `lib/test-knockout.ts` và `/port`. Kiểm solver thật. MIT + notices. |
| [affaan-m/ECC](https://github.com/affaan-m/ECC/tree/4adeee6732a12d1540f49a4d50a38ce8c97f9a53) | A01/E01 · Context profile, contract trước khi giao, re-check trước khi đóng; không nhập mọi hook. MIT. |
| [github/spec-kit](https://github.com/github/spec-kit/tree/425e9b14305d3e19547f36b9371c849c96fe6a74) | I01/I04 · Map FR→AC→case theo `converge`, không buộc sinh tài liệu mọi task. MIT. |
| [open-gsd/gsd-core](https://github.com/open-gsd/gsd-core/tree/d891bb73bf47f9c871e6e58bd6796411a606e7af) | F02/A02 · Fingerprint và validator TDD RED; không lấy `exit 0` của bộ render làm verdict. MIT, snapshot nhánh next. |
| [hieubui2409/sdlc-harness-release](https://github.com/hieubui2409/sdlc-harness-release/tree/f8921815706839912ff377239810e9a4e767e950) | A01 · Tham khảo `test next` và policy/receipt trong bundle 7.6.0. Repo phát triển private, chưa thấy license chung: không sao chép. |
| [trailofbits/skills](https://github.com/trailofbits/skills/tree/c8b882174a4a67ef0ff56ea9eb1f02fd62e764e5) | Q02/Q03 · Học cách giữ ca và đối chứng đỏ/xanh, PBT và lint proof; repo CC BY-SA 4.0, không mặc định MIT. |
| [hao-ai-lab/vstack](https://github.com/hao-ai-lab/vstack/tree/c1398e2668e30472699f1cce08dd367135b7bde7) | P03/Q03 · Đã dùng helper anchors; nghiên cứu contract card, S4, S5, classifier TLC. MIT + kiểm NOTICE. |
| [Shopify/liquid-spec](https://github.com/Shopify/liquid-spec/tree/84bf25e0edbca5f7e530574788b0f875ab331f50) | L02 · Chọn ca lỗi, differential + shrink; phân biệt zero selected và pass; không nhập runtime Ruby. MIT. |

## Source intelligence

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [tree-sitter/tree-sitter](https://github.com/tree-sitter/tree-sitter) | F03 X02 | Thử parser tăng dần đa ngôn ngữ; đo lỗi parse và chi phí so AST hiện có. Không đồng nhất syntax với semantic resolution. |
| [abhigyanpatwari/GitNexus](https://github.com/abhigyanpatwari/GitNexus) | F04 X02 | Đọc graph sẵn có nếu index đúng SHA; kiểm đường gọi qua wrapper, thiếu index quay về phân tích cục bộ + unknown. |
| [microsoft/pyright](https://github.com/microsoft/pyright) | F03 | Thêm type hint và resolved symbol khi có cấu hình đúng; chấm overload, không kết luận side effect từ tên. |
| [Instagram/LibCST](https://github.com/Instagram/LibCST) | F03 Q03 | Chuyển đổi source có giữ comment cho mutant có mục tiêu; test round trip và diff một site. |
| [Technologicat/pyan](https://github.com/Technologicat/pyan) | F04 | So call graph Python trên higher-order/alias với fixture gán nhãn, giữ unresolved khi sai. |
| [networkx/networkx](https://github.com/networkx/networkx) | F04 | SCC, dominator, reachability và đường giải thích. So chi phí với stdlib trước khi thêm dependency. |

## Quan sát và kiểm thử tự động

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [open-telemetry/opentelemetry-python](https://github.com/open-telemetry/opentelemetry-python) | T01 | Nhập span có correlation, lọc attribute trước lưu; span rớt không phải chứng cứ vắng side effect. |
| [coveragepy/coveragepy](https://github.com/coveragepy/coveragepy) | T01 Q02 | Branch coverage, chứng kiến nhánh fault; đo trên code thật, không dùng % làm oracle. |
| [gaogaotiantian/viztracer](https://github.com/gaogaotiantian/viztracer) | T01 | Thử Python execution timelines trên fixture, đo overhead và redaction. |
| [se2p/pynguin](https://github.com/se2p/pynguin) | T02 Q03 | Sinh unit tests sandbox cục bộ; lọc assertion sao chép bug, đo mutant kill riêng. |
| [HypothesisWorks/hypothesis](https://github.com/HypothesisWorks/hypothesis) | T02 L02 | Đã có extra. Dùng state machine, shrink, replay; pin seed + phiên bản và raw trace. |
| [codespecs/daikon](https://github.com/codespecs/daikon) | T02 | Chạy riêng trên trace opt-in, so false candidates với template native; không coi learned invariant là proof. |
| [pschanely/CrossHair](https://github.com/pschanely/CrossHair) | Q02 | Tìm phản ví dụ contract Python thuần; code chạy thật, chỉ dùng fixture; unknown không phải proof. |
| [EvoSuite/evosuite](https://github.com/EvoSuite/evosuite) | X02 | Nghiên cứu search-based test Java khi có consumer JVM, đo assertion quality trên mutant. |
| [boxed/mutmut](https://github.com/boxed/mutmut) | Q03 | Đối chiếu mutant Python với engine sẵn có; tách survivor, timeout, equivalent và lỗi hạ tầng. |
| [schemathesis/schemathesis](https://github.com/schemathesis/schemathesis) | X03 | Sinh case từ OpenAPI trên fake service; không gửi đến endpoint thật; kiểm schema, trạng thái và effect. |
| [pact-foundation/pact-python](https://github.com/pact-foundation/pact-python) | X03 | Consumer contract Python và provider replay riêng; chưa kiểm provider thì ghi giới hạn. |

## Formal methods

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [leanprover/lean4](https://github.com/leanprover/lean4) | P01 P02 | Kernel, Lake và executable, smoke theorem đúng/sai và kiểm type/axiom closure. |
| [leanprover-community/mathlib4](https://github.com/leanprover-community/mathlib4) | P01 | Chỉ thêm lemma chuyên môn khi core thiếu; pin mathlib và toolchain đồng bộ, đo build time. |
| [oOo0oOo/lean-lsp-mcp](https://github.com/oOo0oOo/lean-lsp-mcp) | P01 | Tra goal, diagnostics, lemma theo yêu cầu; LSP không cấp pass, CI chạy proof lại. |
| [lean-dojo/LeanDojo](https://github.com/lean-dojo/LeanDojo) | P01 | Thử benchmark tìm proof trong môi trường cô lập; theo dõi premise leakage và chi phí. |
| [tlaplus/tlaplus](https://github.com/tlaplus/tlaplus) | P03 | Đã có TLC. Check cfg, bounds, coverage và genuine trace trên fixture, không đếm simulation như exhaustive. |
| [tlaplus/tlapm](https://github.com/tlaplus/tlapm) | P03 | Thử proof inductive giao thức thay vì tăng bound mãi; tách TLAPS khỏi TLC. |
| [apalache-mc/apalache](https://github.com/apalache-mc/apalache) | P03 | SMT model checking có giới hạn; so trace trên cùng đặc tả, ghi unsupported semantics. |
| [Z3Prover/z3](https://github.com/Z3Prover/z3) | Q02 | Đã có Z3. SAT witness, SMT preconditions, kiểm sai khác oracle, unknown/timeout phải chặn. |
| [dafny-lang/dafny](https://github.com/dafny-lang/dafny) | P01 X02 | Spike proof-bearing code nếu có consumer. Đo phí đồng bộ proof và implementation. |
| [AeneasVerif/aeneas](https://github.com/AeneasVerif/aeneas) | X02 | Thử Rust subset → Lean; ghi phần chưa hỗ trợ và ranh giới tin cậy translator. |
| [model-checking/kani](https://github.com/model-checking/kani) | X02 | Bounded Rust harness; lưu unwinding bounds, thử lỗi biên thực sự. |
| [verus-lang/verus](https://github.com/verus-lang/verus) | X02 | Nghiên cứu chứng minh code Rust có annotation; so maintenance với DRT. |

## Executable models

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [cedar-policy/cedar-spec](https://github.com/cedar-policy/cedar-spec) | L01 P02 | Mượn DRT, typed generators, shared schema và paired diagnostics; adapter theo domain, không cài Rust nếu không cần. |
| [quint-co/quint](https://github.com/quint-co/quint) | L03 | Executable state specification, sinh ITF với choices; đối chiếu hành động có tên. |
| [quint-co/quint-connect](https://github.com/quint-co/quint-connect) | L03 | Mẫu driver Rust, tái hiện từng bước. Không giả định có Python binding. |
| [thomasnormal/proglib](https://github.com/thomasnormal/proglib) | P01 X02 | Thí nghiệm ngữ nghĩa Python trong Lean trên subset; so Python thật và báo phần không có model, không dùng làm gate mặc định. |

## Reliability

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [jepsen-io/jepsen](https://github.com/jepsen-io/jepsen) | X01 | Lịch sử concurrent operations và consistency checker. Môi trường disposable; học mô hình, không tác động dịch vụ thật. |
| [microsoft/coyote](https://github.com/microsoft/coyote) | X01 | Thử systematic scheduling cho .NET nếu consumer yêu cầu; lưu schedule. |
| [tokio-rs/loom](https://github.com/tokio-rs/loom) | X01 | Mẫu concurrency Rust có instrument, ghi bound và giả định memory model. |
| [awslabs/shuttle](https://github.com/awslabs/shuttle) | X01 | So chiến lược schedule exploration Rust và khả năng replay. |
| [Shopify/toxiproxy](https://github.com/Shopify/toxiproxy) | T03 X01 | Fault proxy loopback opt-in; mặc định fake transport trong tiến trình, xác nhận lỗi đã tiêm. |

## Đánh giá và agent

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [SWE-bench/SWE-bench](https://github.com/SWE-bench/SWE-bench) | E02 | Học cách pin repo/issue/test và đánh giá patch; split chống contamination. |
| [benchflow-ai/skillsbench](https://github.com/benchflow-ai/skillsbench) | E02 | Học paired no-skill vs skill và deterministic scoring; đo riêng theo host/model. |
| [OpenHands/OpenHands](https://github.com/OpenHands/OpenHands) | A02 E02 | Tích hợp command protocol trên snapshot nếu có phép, đo artifact và chi phí thay vì fork agent runtime. |
| [SWE-agent/SWE-agent](https://github.com/SWE-agent/SWE-agent) | A02 E02 | Đối chiếu Agent–Computer Interface, ghi lệnh thực tế và patch digest. |
| [UKGovernmentBEIS/inspect_ai](https://github.com/UKGovernmentBEIS/inspect_ai) | E02 | Thử grader adapter và telemetry; tách tool errors khỏi điểm agent. |

## Skill hỗ trợ authoring

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [leanprover/skills](https://github.com/leanprover/skills) | P01 | Tham khảo `lean-proof` chính thức và setup theo host; opt-in hướng dẫn, không mặc định cài. |
| [cameronfreer/lean4-skills](https://github.com/cameronfreer/lean4-skills) | P01 | So guided proof workflow với native; đo số repair loops. |
| [tlaplus/agentskills](https://github.com/tlaplus/agentskills) | P03 | `tlaplus-from-source`, split action và thêm biến; counterexample khi mất action. |
| [alok/vericoding-skill](https://github.com/alok/vericoding-skill) | I02 P01 | Đọc cách khóa statement, kiểm edit và axiom; không coi skill là ACL. |
| [hirosassa/lean-verify](https://github.com/hirosassa/lean-verify) | P01 | So proof mẫu chuyển đổi số và overflow; không ngoại suy sang hệ động. |
| [hyhmrright/brooks-lint](https://github.com/hyhmrright/brooks-lint) | Q02 | Thử subset contract số nguyên Python, so với code và test tràn miền. |

## Design, governance và nguồn minh họa

| Nguồn | Task | Thử nghiệm hoặc giới hạn |
|---|---|---|
| [microsoft/playwright](https://github.com/microsoft/playwright) | X03 | Đã có browser extra. Journey + screenshot với browser đúng build, font và viewport pin. |
| [dequelabs/axe-core](https://github.com/dequelabs/axe-core) | X03 | Đối chứng accessibility có nhãn; không thay kiểm keyboard và người dùng. |
| [storybookjs/storybook](https://github.com/storybookjs/storybook) | X03 | Fixture component variants và visual states, ưu tiên offline snapshot. |
| [figma/mcp-server-guide](https://github.com/figma/mcp-server-guide) | X03 | Design input adapter nếu người dùng có quyền; mặc định fixture token và asset tự tạo. |
| [in-toto/attestation](https://github.com/in-toto/attestation) | E01 | Statement subject digest + predicate versioned; HMAC nội bộ không tự thành provenance chuỗi cung ứng. |
| [open-policy-agent/opa](https://github.com/open-policy-agent/opa) | E01 | Chỉ PoC Rego khi nhiều team có policy khác nhau; kiểm kết quả trùng evaluator native. |
| [lexifina/lean-us-law](https://github.com/lexifina/lean-us-law) | I02 Q02 | Bài học từ logic luật: kiểm trích dẫn khác với kiểm tính đúng của diễn giải. |

## Tài liệu và lựa chọn bổ sung

- F03–T02 · AST không chạy module; sys.monitoring cần Python 3.12+, 3.11 có driver tường minh: [Python AST](https://docs.python.org/3/library/ast.html), [sys.monitoring](https://docs.python.org/3/library/sys.monitoring.html), [Daikon manual](https://plse.cs.washington.edu/daikon/), [Hypothesis stateful](https://hypothesis.readthedocs.io/en/latest/stateful.html), [CrossHair limits](https://crosshair.readthedocs.io/en/latest/limitations.html).
- P01, P03, X01 · xác thực proof, mô hình mẫu và tham khảo nền tảng thương mại (không giả định mã mở): [Lean validation](https://lean-lang.org/doc/reference/latest/ValidatingProofs/), [tlc-fixtures](https://github.com/tlaplus/Examples), [Antithesis](https://antithesis.com/).
- A01/E02 · adapter theo host, benchmark cùng scope, không cấp quyền thực thi qua MCP read-only: [Agent Skills](https://agentskills.io/specification), [MCP](https://modelcontextprotocol.io/specification/2025-06-18/server/tools), [SWE-bench](https://www.swebench.com/).
- E01 · provenance, boundary CI, isolation và báo cáo static: [SLSA](https://slsa.dev/spec/v1.2/verifying-artifacts), [GitHub required checks](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-protected-branches/about-protected-branches), [bwrap](https://github.com/containers/bubblewrap), [OSV](https://github.com/google/osv-scanner), [GitHub CodeQL SARIF spec](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html).
- X02 · lựa chọn kỹ thuật lint/test theo stack: [Ruff](https://github.com/astral-sh/ruff), [Pytest](https://github.com/pytest-dev/pytest), [Vitest](https://github.com/vitest-dev/vitest), [fast-check](https://github.com/dubzzz/fast-check), [proptest](https://github.com/proptest-rs/proptest), [jqwik](https://github.com/jqwik-team/jqwik), [rapid](https://github.com/flyingmutant/rapid).
- F02/X03 · chọn test và cache không thay thế kiểm đầy đủ: [Pants](https://www.pantsbuild.org/stable/docs/using-pants/advanced-target-selection), [Testmon](https://www.testmon.org/), [Bazel](https://bazel.build/remote/caching).
- X03 · thiết kế, chuyển động tùy chọn, kiểm quyền và accessibility, provider contract: [Pact](https://docs.pact.io/getting_started/how_pact_works), [Figma](https://developers.figma.com/docs/figma-mcp-server/), [WCAG](https://www.w3.org/TR/WCAG22/), [GSAP](https://gsap.com/docs/v3/).

Các guide thiên về phong cách từng nhắc tới (Design Taste, High-End Visual Design, Minimalist UI, Industrial Brutalist UI, Image-to-Code, Brandkit, GSAP, prototype) chỉ là tùy chọn nếu host có sẵn, không phải preset đã phát hành hay quyền dùng tài sản. Thử X03 với cùng brief/token/focus order; chấm kết quả, không chấm việc agent đã đọc bao nhiêu style prompt. Không có URL upstream được xác nhận thì không tự gán nguồn. Các bài về Shopify, Lexifina, chi phí context và kỹ thuật nền nằm ở [papers.md](papers.md).
