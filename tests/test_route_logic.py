"""IDOR and mass-assignment route checks (scanner/static_analysis/route_logic.py)."""
from __future__ import annotations

import pytest

from scanner.static_analysis.route_logic import run_route_logic


def _scan(tmp_path, code, name):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return run_route_logic(tmp_path)


def _rules(found):
    return sorted(f.explanation.split("]")[0].lstrip("[") for f in found)


@pytest.mark.parametrize("code,rule", [
    ("exports.read = async (req, res) => {\n  const t = await Ticket.findById(req.params.id);\n  res.json(t);\n};\n", "IDOR001"),
    ("app.delete('/p/:id', async (req, res) => {\n  await Post.findByIdAndDelete(req.params.id);\n  res.sendStatus(204);\n});\n", "IDOR001"),
    ("app.get('/o/:id', async (req, res) => {\n  const o = await Order.findOne({ _id: req.params.id });\n  res.json(o);\n});\n", "IDOR001"),
    ("app.get('/o/:id', async (req, res) => {\n  const o = await prisma.order.findUnique({ where: { id: req.params.id } });\n  res.json(o);\n});\n", "IDOR001"),
    ("app.post('/u', async (req, res) => {\n  const u = await User.create(req.body);\n  res.json(u);\n});\n", "MA001"),
    ("app.post('/u', async (req, res) => {\n  const u = new User(req.body);\n  await u.save();\n});\n", "MA001"),
    ("app.put('/u', async (req, res) => {\n  Object.assign(user, req.body);\n  await user.save();\n});\n", "MA001"),
    ("app.put('/u/:id', async (req, res) => {\n  await Profile.findByIdAndUpdate(req.params.id, req.body);\n});\n", "MA001"),
    ("app.put('/u/:id', async (req, res) => {\n  await Item.updateOne({ _id: x }, { $set: req.body });\n});\n", "MA001"),
])
def test_js_flagged(tmp_path, code, rule):
    found = _scan(tmp_path, code, "r.js")
    assert rule in _rules(found)
    assert all(f.rule_source == "aegis-routes" and f.category == "access_control" for f in found)


@pytest.mark.parametrize("code", [
    # ownership is part of the lookup or the handler
    "app.get('/t/:id', async (req, res) => {\n  const t = await Ticket.findOne({ _id: req.params.id, owner: req.user.id });\n});\n",
    "app.get('/t/:id', async (req, res) => {\n  const t = await Ticket.findById(req.params.id);\n  if (t.owner !== req.user.id) return res.sendStatus(403);\n});\n",
    # public, non-sensitive model read
    "app.get('/c/:id', async (req, res) => {\n  res.json(await Category.findById(req.params.id));\n});\n",
    # fields are picked
    "app.post('/u', async (req, res) => {\n  const { name, email } = req.body;\n  await User.create({ name, email });\n});\n",
    "app.post('/u', async (req, res) => {\n  await User.create(_.pick(req.body, ['name']));\n});\n",
    # not a model
    "app.post('/x', (req, res) => {\n  const d = new Date(req.body);\n  const c = axios.create(req.body);\n  Object.assign({}, req.body);\n});\n",
    # id comes from somewhere else
    "async function f(id) {\n  return Ticket.findById(id);\n}\n",
])
def test_js_quiet(tmp_path, code):
    assert _scan(tmp_path, code, "r.js") == []


@pytest.mark.parametrize("code,rule", [
    ("from django.shortcuts import get_object_or_404\ndef view(request, pk):\n    o = get_object_or_404(Order, pk=pk)\n    return o\n", "IDOR001"),
    ("def view(request, pk):\n    t = Ticket.objects.get(pk=pk)\n    t.delete()\n", "IDOR001"),
    ("@app.route('/n/<int:note_id>')\ndef note(note_id):\n    return Note.query.get(note_id)\n", "IDOR001"),
    ("@app.route('/n/<int:id>', methods=['DELETE'])\ndef rm(id):\n    x = Widget.query.filter_by(id=id).first()\n    db.session.delete(x)\n", "IDOR001"),
    ("def view(request):\n    u = User.objects.create(**request.data)\n", "MA001"),
    ("@app.post('/u')\ndef make():\n    u = User(**request.get_json())\n", "MA001"),
    ("def view(request):\n    for k, v in request.POST.items():\n        setattr(obj, k, v)\n", "MA001"),
])
def test_python_flagged(tmp_path, code, rule):
    assert rule in _rules(_scan(tmp_path, code, "v.py"))


@pytest.mark.parametrize("code", [
    "def view(request, pk):\n    o = get_object_or_404(Order, pk=pk, user=request.user)\n",
    "def view(request, pk):\n    t = Ticket.objects.get(pk=pk)\n    if t.owner != request.user:\n        raise PermissionDenied\n",
    "def view(request, pk):\n    return Category.objects.get(pk=pk)\n",
    "def view(request):\n    data = serializer.validated_data\n    User.objects.create(**data)\n",
    "def view(request):\n    User.objects.create(name=request.POST['name'])\n",
    "@app.route('/n/<int:note_id>')\ndef note(note_id):\n    return Note.query.get(note_id, current_user)\n",
    "def helper(pk):\n    return Ticket.objects.get(pk=pk)\n",
    "def view(request):\n    d = dict(**request.json)\n",
])
def test_python_quiet(tmp_path, code):
    assert _scan(tmp_path, code, "v.py") == []


def test_word_in_comment_is_not_a_check(tmp_path):
    code = "app.get('/u/:id', async (req, res) => {\n  // should check the caller's role\n  res.json(await User.findById(req.params.id));\n});\n"
    assert _rules(_scan(tmp_path, code, "r.js")) == ["IDOR001"]


def test_skips_and_robustness(tmp_path):
    code = "app.post('/u', (req, res) => { User.create(req.body); });\n"
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(code, encoding="utf-8")
    (tmp_path / "bad.py").write_text("def (:\n", encoding="utf-8")
    assert run_route_logic(tmp_path) == []
    (tmp_path / "ok.js").write_text(code, encoding="utf-8")
    assert len(run_route_logic(tmp_path)) == 1
    assert run_route_logic(tmp_path, files=[]) == []


def test_class_based_view_methods_are_checked(tmp_path):
    code = ("class TicketAPI(Resource):\n    def get(self, ticket_id):\n        return Ticket.query.filter_by(id=ticket_id).first_or_404()\n")
    assert _rules(_scan(tmp_path, code, "v.py")) == ["IDOR001"]


def test_admin_only_handler_is_quiet(tmp_path):
    code = ("class TicketAPI(Resource):\n    @admins_only\n    def get(self, ticket_id):\n"
            "        return Ticket.query.filter_by(id=ticket_id).first_or_404()\n")
    assert _scan(tmp_path, code, "v.py") == []


def test_handler_registered_behind_admin_middleware_is_quiet(tmp_path):
    (tmp_path / "controller.js").write_text(
        "exports.getOrder = asyncHandler(async (req, res) => {\n  res.json(await Order.findById(req.params.id));\n});\n"
        "exports.delUser = asyncHandler(async (req, res) => {\n  await User.findById(req.params.id).remove();\n});\n", encoding="utf-8")
    (tmp_path / "routes.js").write_text(
        "router.route('/:id').get(protect, getOrder);\nrouter.route('/u/:id').delete(protect, admin, delUser);\n", encoding="utf-8")
    found = run_route_logic(tmp_path)
    assert [f.line_start for f in found] == [2]          # only getOrder: protect alone is not an ownership check


def test_inline_handler_behind_role_middleware_is_quiet(tmp_path):
    code = ("router.delete('/:id', protect, requireRole('admin'), async (req, res) => {\n  await Post.findByIdAndDelete(req.params.id);\n});\n"
            "router.delete('/p/:id', protect, async (req, res) => {\n  await Post.findByIdAndDelete(req.params.id);\n});\n")
    assert [f.line_start for f in _scan(tmp_path, code, "r.js")] == [5]


@pytest.mark.parametrize("code", [
    # a pagination helper and service calls are not ORM writes (found on NodeBB)
    "app.get('/p', async (req, res) => {\n  const pg = pagination.create(page, pageCount, req.query);\n  res.json(pg);\n});\n",
    "app.post('/t', async (req, res) => {\n  const t = await api.topics.create(req, req.body);\n  res.json(t);\n});\n",
])
def test_js_service_calls_are_not_mass_assignment(tmp_path, code):
    assert "MA001" not in _rules(_scan(tmp_path, code, "r.js"))


def test_python_class_scoped_queryset_and_staff_areas_are_not_flagged(tmp_path):
    scoped = ("from django.shortcuts import get_object_or_404\n\n\nclass V(ObjectEditView):\n    queryset = Thing.objects.all()\n\n"
              "    def post(self, request, pk):\n        t = get_object_or_404(self.queryset, pk=pk)\n        t.delete()\n")
    assert _scan(tmp_path, scoped, "v.py") == []
    plain = ("from django.shortcuts import get_object_or_404\n\n\ndef drop(request, pk):\n"
             "    t = get_object_or_404(Order, pk=pk)\n    t.delete()\n")
    assert _rules(_scan(tmp_path, plain, "w.py")) == ["IDOR001"]
    # an admin folder inside the project is staff-only; a user dashboard, or a project stored under "admin", is not
    for rel, flagged in (("p1/admin/w.py", False), ("p2/dashboard/w.py", True)):
        f = tmp_path / rel
        f.parent.mkdir(parents=True)
        f.write_text(plain, encoding="utf-8")
        assert bool(run_route_logic(tmp_path / rel.split("/")[0])) is flagged, rel
    assert _rules(run_route_logic(tmp_path / "p1" / "admin")) == ["IDOR001"]


@pytest.mark.parametrize("call", ["userModel.create(req.body)", "user.create(req.body)", "collection.insertOne(req.body)"])
def test_js_lower_case_models_are_still_flagged(tmp_path, call):
    assert _rules(_scan(tmp_path, f"app.post('/u', async (req, res) => {{\n  await {call};\n}});\n", "r.js")) == ["MA001"]
