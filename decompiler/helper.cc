#include "libdecomp.hh"
#include <chrono>
#include <cstring>
#include <iostream>
#include <thread>

using namespace std;
using namespace ghidra;

static const uintb EXIT = 0x80000000;

struct Sec { uintb va, off, fsize, msize; bool ro; };

class PeImage : public LoadImage {
  ifstream file;
public:
  vector<Sec> secs;
  vector<pair<uintb, uintb>> hidden;
  uintb dispatcher = 0;
  AddrSpace *space = nullptr;
  explicit PeImage(const string &f) : LoadImage(f), file(f, ios::binary) {
    if (!file) throw LowlevelError("cannot open " + f);
  }
  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    memset(ptr, 0, size);
    uintb a = addr.getOffset();
    if (dispatcher && a == dispatcher) {
      memcpy(ptr, "\xff\xe0", min(size, 2));
      return;
    }
    for (auto &h : hidden)
      if (a >= h.first && a < h.second) {
        memcpy(ptr, "\xe9\xfb\xff\xff\x7f", min(size, 5));
        return;
      }
    bool any = false;
    for (const Sec &s : secs) {
      if (a >= s.va + s.msize || a + size <= s.va) continue;
      any = true;
      uintb lo = max(a, s.va), hi = min(a + size, s.va + min(s.fsize, s.msize));
      if (lo >= hi) continue;
      file.clear();
      file.seekg((streamoff)(s.off + (lo - s.va)));
      file.read((char *)ptr + (lo - a), (streamsize)(hi - lo));
    }
    if (!any) throw DataUnavailError("no bytes at this address");
  }
  void getReadonly(RangeList &list) const override {
    for (const Sec &s : secs)
      if (s.ro && s.msize) list.insertRange(space, s.va, s.va + s.msize - 1);
  }
  string getArchType(void) const override { return "pe"; }
  void adjustVma(long) override {}
};

class PeArch : public SleighArchitecture {
  vector<Sec> secs;
  void buildLoader(DocumentStorage &) override {
    collectSpecFiles(*errorstream);
    PeImage *p = new PeImage(getFilename());
    p->secs = secs;
    loader = p;
  }
  void resolveArchitecture(void) override {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }
  void buildCoreTypes(DocumentStorage &) override {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("char", 1, TYPE_INT, true);
    types->setCoreType("wchar16", 2, TYPE_INT, true);
    types->setCoreType("wchar32", 4, TYPE_INT, true);
    types->setCoreType("code", 1, TYPE_CODE, false);
    for (int4 n : {1, 2, 4, 8, 16}) {
      string bits = to_string(n * 8);
      types->setCoreType("u" + bits, n, TYPE_UINT, false);
      types->setCoreType("i" + bits, n, TYPE_INT, false);
      if (n <= 8) types->setCoreType("undefined" + to_string(n), n, TYPE_UNKNOWN, false);
    }
    types->setCoreType("f32", 4, TYPE_FLOAT, false);
    types->setCoreType("f64", 8, TYPE_FLOAT, false);
    types->setCoreType("f80", 10, TYPE_FLOAT, false);
    types->setCoreType("f128", 16, TYPE_FLOAT, false);
    types->cacheCoreTypes();
  }
  void postSpecFile(void) override {
    Architecture::postSpecFile();
    ((PeImage *)loader)->space = getDefaultCodeSpace();
  }
public:
  void dispatch(uintb at) { ((PeImage *)loader)->dispatcher = at; }
  void hide(uintb from, uintb to) { ((PeImage *)loader)->hidden.push_back({from, to}); }
  PeArch(const string &f, const string &abi, const vector<Sec> &s, ostream *err)
    : SleighArchitecture(f, "x86:LE:64:default:" + abi, err), secs(s) {}
};

struct Repeats : Action {
  static void set(Action *a, bool on) {
    uint4 Action::*f = &Repeats::flags;
    a->*f = on ? a->*f | rule_repeatapply : a->*f & ~uint4(rule_repeatapply);
  }
};

static void analyse(Funcdata &fd, chrono::steady_clock::time_point deadline)
{
  Action *all = fd.getArch()->allacts.getCurrent();
  all->reset(fd);
  all->setBreakPoint(Action::break_start, "heritage");
  int4 typed = 0;
  bool hurry = false;
  while (all->perform(fd) < 0) {
    typed = fd.hasTypeRecoveryStarted() ? typed + 1 : 0;
    hurry = typed > 3 && chrono::steady_clock::now() > deadline;
    for (const char *loop : {"mainloop", "fullloop"}) Repeats::set(all->getSubAction(loop), !hurry);
  }
  if (hurry) fd.warningHeader("Simplified less than usual to finish in time");
}

struct Item { string kind, name; uintb va = 0, size = 0; };

static int run(void)
{
  auto deadline = chrono::steady_clock::now() + chrono::seconds(25);
  string line, spec, path, abi = "windows";
  vector<Sec> secs;
  vector<Item> items;
  while (getline(cin, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    istringstream s(line);
    Item it;
    s >> it.kind;
    if (it.kind == "spec" || it.kind == "file" || it.kind == "abi") {
      s >> ws;
      getline(s, it.kind == "spec" ? spec : it.kind == "file" ? path : abi);
      continue;
    }
    s >> hex >> it.va;
    if (it.kind == "sec") {
      Sec c{it.va, 0, 0, 0, false};
      s >> c.off >> c.fsize >> c.msize >> c.ro;
      secs.push_back(c);
      continue;
    }
    if (it.kind == "data" || it.kind == "hide") s >> it.size;
    s >> ws;
    getline(s, it.name);
    items.push_back(it);
    if (it.kind == "go") break;
  }
  if (items.empty() || items.back().kind != "go") { cerr << "incomplete request\n"; return 2; }

  startDecompilerLibrary(vector<string>{spec});
  ostringstream log;
  PeArch arch(path, abi, secs, &log);
  DocumentStorage store;
  arch.init(store);
  AddrSpace *ram = arch.getDefaultCodeSpace();
  Scope *glb = arch.symboltab->getGlobalScope();
  Item go = items.back();
  items.pop_back();
  if (!items.empty() && items.back().kind == "parts") {
    Item &p = items.back();
    ostringstream all;
    all << hex << p.va << " " << p.name;
    go.va += EXIT;
    arch.dispatch(go.va);
    p = Item{"switch", all.str(), go.va};
  }
  Funcdata *fd = glb->addFunction(Address(ram, go.va), go.name)->getFunction();
  auto func = [&](const Item &i) {
    Funcdata *f = glb->findFunction(Address(ram, i.va));
    return f ? f : glb->addFunction(Address(ram, i.va), i.name)->getFunction();
  };
  uintb ext = 0x7fff00000000;
  Datatype *ch = arch.types->getTypeChar(1);
  for (const Item &i : items) {
    try {
      Address a(ram, i.va);
      if (i.kind == "func") func(i);
      else if (i.kind == "switch") {
        vector<Address> targets;
        istringstream t(i.name);
        uintb x;
        while (t >> hex >> x) targets.push_back(Address(ram, x));
        fd->installJumpTable(a)->setOverride(targets, Address(), 0, 0);
      }
      else if (i.kind == "noret") func(i)->getFuncProto().setNoReturn(true);
      else if (i.kind == "fixup") {
        int4 id = arch.pcodeinjectlib->getPayloadId(InjectPayload::CALLFIXUP_TYPE, i.name);
        if (id >= 0) func(i)->getFuncProto().setInjectId(id);
      }
      else if (i.kind == "hide") arch.hide(i.va, i.size);
      else if (i.kind == "exit") {
        glb->addFunction(Address(ram, i.va + EXIT), i.name);
        fd->getOverride().insertFlowOverride(a, "callreturn");
      }
      else if (i.kind == "tail") fd->getOverride().insertFlowOverride(a, "callreturn");
      else if (i.kind == "import") {
        Address e(ram, ext += 16);
        glb->addFunction(e, i.name);
        glb->addExternalRef(a, e, i.name);
      }
      else if (i.kind == "data") {
        Symbol *sym = glb->addSymbol(i.name, arch.types->getTypeArray((int4)i.size, ch), a, Address())->getSymbol();
        glb->setAttribute(sym, Varnode::namelock | Varnode::typelock);
      }
      else if (i.kind == "note") arch.commentdb->addComment(Comment::user2, fd->getAddress(), a, i.name);
    } catch (LowlevelError &e) {
      cerr << i.kind << " " << hex << i.va << ": " << e.explain << "\n";
    }
  }
  fd->followFlow(Address(ram, 0), Address(ram, ram->getHighest()));
  analyse(*fd, deadline);
  arch.print->setOutputStream(&cout);
  arch.print->setMaxLineSize(140);
  arch.print->setInstructionComment(Comment::user2 | Comment::warning);
  arch.print->docFunction(fd);
  cout.flush();
  return 0;
}

int main(void)
{
  thread([] { this_thread::sleep_for(chrono::seconds(60)); quick_exit(1); }).detach();
  int rc;
  try { rc = run(); }
  catch (LowlevelError &e) { cerr << e.explain << "\n"; rc = 1; }
  catch (DecoderError &e) { cerr << e.explain << "\n"; rc = 1; }
  catch (std::exception &e) { cerr << e.what() << "\n"; rc = 1; }
  cerr.flush();
  quick_exit(rc);
}
