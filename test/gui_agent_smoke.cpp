// The AI Assistant panel, offscreen, with a scripted model instead of an API:
// a turn that scans, asks to write (allowed) and saves a record; a change the
// user declines; Stop during a slow request; the table handed to the address
// list; what "Allow for this chat" covers; the questions the approvals ask;
// a process the model opened staying open; and which API addresses a saved
// key may go to. Pass --screenshot FILE to render the panel after the first turn.

#include "gui/agent_panel.hpp"

#include <QApplication>
#include <QSettings>
#include <QTcpServer>
#include <QTcpSocket>
#include <QDir>
#include <QElapsedTimer>
#include <QPushButton>
#include <QThread>

#include <atomic>
#include <mutex>

#include <cstdio>
#include <cstring>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <unistd.h>

#include "platform/linux/linux_process.hpp"

static volatile int32_t g_health = 4711;
static volatile int32_t g_gold = 1234567;   // the cheat creator's run: a value no other test touches
static int failures = 0;

static void check(const char* name, bool ok, const QString& detail = {}) {
    std::printf("  %s: %s%s\n", name, ok ? "OK" : "FAILED", ok || detail.isEmpty() ? "" : (" (" + detail.toStdString() + ")").c_str());
    if (!ok) ++failures;
}

static bool waitFor(const std::function<bool()>& condition, int ms = 10000) {
    QElapsedTimer timer;
    timer.start();
    while (!condition() && timer.elapsed() < ms) {
        QApplication::processEvents(QEventLoop::AllEvents, 20);
        QThread::msleep(5);
    }
    return condition();
}

int main(int argc, char** argv) {
    int ready[2];
    if (pipe(ready) != 0) return 1;
    const pid_t child = fork();
    if (child == 0) {
        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (write(ready[1], "x", 1) != 1) _exit(1);
        for (;;) pause();
    }
    char byte;
    if (read(ready[0], &byte, 1) != 1) return 1;
    qputenv("QT_QPA_PLATFORM", qgetenv("QT_QPA_PLATFORM").isEmpty() ? "offscreen" : qgetenv("QT_QPA_PLATFORM"));
    QApplication app(argc, argv);
    QApplication::setOrganizationName("cheat-engine-linux-test");
    const char* screenshot = argc > 2 && !std::strcmp(argv[1], "--screenshot") ? argv[2] : nullptr;

    char address[32];
    std::snprintf(address, sizeof address, "0x%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_health)));
    const std::string decimal = std::to_string(reinterpret_cast<uintptr_t>(&g_health));
    auto health = [&] {
        int32_t v = 0;
        (void)ce::os::LinuxProcessHandle(child).read(reinterpret_cast<uintptr_t>(&g_health), &v, sizeof v);
        return v;
    };

    std::printf("── AI Assistant panel (scripted model) ──\n");
    std::vector<std::string> replies = {
        R"({"content":[{"type":"text","text":"Looking for 4711."},{"type":"tool_use","id":"a","name":"first_scan","input":{"type":"i32","value":"4711"}}]})",
        R"({"content":[{"type":"tool_use","id":"b","name":"write","input":{"address":")" + std::string(address) + R"(","type":"i32","value":"999"}}]})",
        R"({"content":[{"type":"tool_use","id":"c","name":"add_record","input":{"address":")" + std::string(address) + R"(","type":"i32","description":"Health"}}]})",
        R"({"content":[{"type":"text","text":"Health is now **999**."}]})",
        R"({"content":[{"type":"tool_use","id":"d","name":"write","input":{"address":")" + std::string(address) + R"(","type":"i32","value":"5"}}]})",
        R"({"content":[{"type":"text","text":"Left it alone."}]})",
        R"({"content":[{"type":"tool_use","id":"e","name":"attach","input":{"target":")" + std::to_string(getpid()) + R"("}}]})",
        R"({"content":[{"type":"text","text":"Not opened."}]})",
        // "Allow for this chat": a write with the address as a JSON number, a
        // second write it covers, and an attach it does not.
        R"({"content":[{"type":"tool_use","id":"f","name":"write","input":{"address":)" + decimal + R"(,"type":"i32","value":"777"}}]})",
        R"({"content":[{"type":"tool_use","id":"g","name":"write","input":{"address":")" + std::string(address) + R"(","type":"i32","value":"778"}}]})",
        R"({"content":[{"type":"tool_use","id":"h","name":"attach","input":{"target":")" + std::to_string(getpid()) + R"("}}]})",
        R"({"content":[{"type":"text","text":"Done."}]})",
        // The questions: freeze, breakpoint, disabling a script, saving.
        R"({"content":[{"type":"tool_use","id":"i","name":"set_frozen","input":{"index":0,"frozen":true,"value":"5"}}]})",
        R"({"content":[{"type":"tool_use","id":"j","name":"find_accessed_addresses","input":{"address":")" + std::string(address) + R"("}}]})",
        R"({"content":[{"type":"tool_use","id":"k","name":"aa_disable","input":{"id":1}}]})",
        R"({"content":[{"type":"tool_use","id":"l","name":"save_table","input":{"path":"smoke-table.CT"}}]})",
        R"({"content":[{"type":"text","text":"Asked."}]})",
        // With no process open in the main window, the model opens one itself.
        R"({"content":[{"type":"tool_use","id":"m","name":"attach","input":{"target":")" + std::to_string(child) + R"("}}]})",
        R"({"content":[{"type":"text","text":"Attached."}]})",
        R"({"content":[{"type":"text","text":"Still attached."}]})",
    };
    std::atomic<size_t> next{0};
    std::atomic<bool> slow{false};
    std::vector<std::string> bodies;
    std::mutex bodiesLock;

    auto* panel = new ce::gui::AgentPanel;
    panel->resize(420, 640);
    panel->show();
    panel->setTarget(child, "agent-smoke-child");
    std::vector<ce::CheatEntry> handed;
    panel->setTableSink([&](const std::vector<ce::CheatEntry>& entries) { handed = entries; });
    panel->setTransportForTesting([&](const ce::ChatHttpRequest& request) {
        { std::lock_guard lock(bodiesLock); bodies.push_back(request.body); }
        if (slow) {   // a request that only ends when the user presses Stop
            for (int i = 0; i < 300 && slow; ++i) QThread::msleep(20);
            return ce::ChatHttpResponse{0, {}, "stopped"};
        }
        const size_t i = next++;
        return i < replies.size() ? ce::ChatHttpResponse{200, replies[i], {}} : ce::ChatHttpResponse{500, "{}", {}};
    });
    bool finished = false, finishedOk = false;
    QObject::connect(panel, &ce::gui::AgentPanel::turnFinished, [&](bool ok) { finished = true; finishedOk = ok; });

    panel->send("My health shows 4711. Set it to 999.");
    check("a change waits for the user's answer", waitFor([&] { return panel->approvalPending(); }) && health() == 4711);
    if (screenshot) {
        waitFor([] { return false; }, 200);   // let the approval bar show
        panel->grab().save(QString(screenshot).replace(".png", "-approval.png"));
    }
    check("the context names the open process", !bodies.empty() && bodies.front().find("agent-smoke-child") != std::string::npos);
    panel->answerApproval(true);
    check("the turn finishes", waitFor([&] { return finished; }) && finishedOk);
    check("the allowed write happened", health() == 999, QString::number(health()));
    const QString transcript = panel->transcriptText();
    check("the transcript shows replies, tool calls and results",
          transcript.contains("Looking for 4711.") && transcript.contains("Health is now 999") &&
          transcript.contains("first_scan type=i32 value=4711") && transcript.contains("attached to"), transcript.right(400));
    if (screenshot) panel->grab().save(screenshot);

    QPushButton* addButton = nullptr;
    for (auto* button : panel->findChildren<QPushButton*>()) if (button->text() == "Add to address list") addButton = button;
    check("Add to address list is offered", addButton && addButton->isEnabled());
    if (addButton) addButton->click();
    check("the address list receives the saved record", handed.size() == 1 && handed[0].description == "Health");

    finished = false;
    panel->send("Now set it to 5.");
    check("a second change asks again", waitFor([&] { return panel->approvalPending(); }));
    panel->answerApproval(false);
    check("a declined change is not made", waitFor([&] { return finished; }) && health() == 999);
    check("the model is told it was declined", bodies.size() >= 6 && bodies[5].find("declined") != std::string::npos);

    finished = false;
    slow = true;
    panel->send("Do something slow.");
    QThread::msleep(100);
    for (auto* button : panel->findChildren<QPushButton*>()) if (button->text() == "Stop") button->click();
    slow = false;
    check("Stop ends a turn", waitFor([&] { return finished; }) && !finishedOk);
    check("the panel takes a new message after Stop", !panel->busy());

    finished = false;
    panel->send("Open the other program.");
    check("opening another process asks first", waitFor([&] { return panel->approvalPending(); }));
    panel->answerApproval(false);
    check("a declined attach is not made", waitFor([&] { return finished; }) &&
          panel->transcriptText().contains("attach target=" + QString::number(getpid()) + " \u2192 refused"),
          panel->transcriptText().right(300));

    finished = false;
    panel->send("Set it to 777, then 778.");
    check("a write shows its address in 0x form", waitFor([&] { return panel->approvalPending(); }) &&
          panel->approvalText().contains(QString(address) + " in agent-smoke-child (PID ") &&
          !panel->approvalText().contains(QString::fromStdString(decimal)), panel->approvalText());
    panel->answerApproval(true, true);
    check("Allow for this chat covers the next write", waitFor([&] { return health() == 778; }), QString::number(health()));
    check("Allow for this chat does not cover opening a process", waitFor([&] { return panel->approvalPending(); }) &&
          panel->approvalText().contains("Let the assistant open"), panel->approvalText());
    panel->answerApproval(false);
    check("the turn with the grant finishes", waitFor([&] { return finished; }));

    // A new target (here a new name) ends the grant.
    panel->setTarget(child, "agent-smoke-renamed");
    finished = false;
    panel->send("Show me the questions.");
    const bool freezeAsked = waitFor([&] { return panel->approvalPending(); });
    const QString freeze = panel->approvalText();
    check("a freeze asks again after the target changed, naming the record, type and address",
          freezeAsked && freeze.startsWith("Freeze \"Health\" (4 Bytes at ") && freeze.contains(address) &&
          freeze.contains(") at 5 in agent-smoke-renamed (PID "), freeze);
    panel->answerApproval(false);
    check("a breakpoint asks first", waitFor([&] { return panel->approvalPending() && panel->approvalText().startsWith("Put a breakpoint"); }) &&
          panel->approvalText().contains(QString("Put a breakpoint at %1 in agent-smoke-renamed").arg(address)), panel->approvalText());
    panel->answerApproval(false);
    check("disabling a script asks first", waitFor([&] { return panel->approvalPending() && panel->approvalText().startsWith("Disable"); }) &&
          panel->approvalText().contains("Disable script #1 in agent-smoke-renamed"), panel->approvalText());
    panel->answerApproval(false);
    check("saving shows the absolute path", waitFor([&] { return panel->approvalPending() && panel->approvalText().startsWith("Save"); }) &&
          panel->approvalText().contains(QDir::currentPath() + "/smoke-table.CT"), panel->approvalText());
    panel->answerApproval(false);
    check("the questions turn finishes", waitFor([&] { return finished; }) && health() == 778);

    // Closing the process in the main window leaves it: the records go, so
    // there is nothing left to add to the address list.
    panel->setTarget(0, {});
    check("closing the process leaves it", waitFor([&] { return addButton && !addButton->isEnabled(); }));

    // A process the model opened (with the user's Allow) stays open after the turn.
    finished = false;
    panel->send("Open it again.");
    check("the model asks to open a process", waitFor([&] { return panel->approvalPending(); }));
    panel->answerApproval(true);
    check("the attach turn finishes", waitFor([&] { return finished; }) && finishedOk);
    finished = false;
    panel->send("Are you still attached?");
    check("the model's process stays open across turns", waitFor([&] { return finished; }) &&
          bodies.back().find("You are attached to PID " + std::to_string(child)) != std::string::npos);

    // The one-box cheat creator: the user sees the wish, the model gets the recipe.
    {
        std::vector<std::string> creatorBodies;
        std::mutex creatorLock;
        auto* creator = new ce::gui::AgentPanel;
        creator->setTarget(child, "agent-smoke-child");
        creator->setTransportForTesting([&](const ce::ChatHttpRequest& request) {
            { std::lock_guard lock(creatorLock); creatorBodies.push_back(request.body); }
            return ce::ChatHttpResponse{200, R"({"content":[{"type":"text","text":"What does the game show for your health now?"}]})", {}};
        });
        bool creatorDone = false;
        QObject::connect(creator, &ce::gui::AgentPanel::turnFinished, [&](bool) { creatorDone = true; });
        const bool started = creator->startCheatCreator("  Infinite \"health\"  ", "Smoke Game");
        const bool asked = started && waitFor([&] { return creatorDone; });
        std::string body;
        { std::lock_guard lock(creatorLock); if (!creatorBodies.empty()) body = creatorBodies.back(); }
        const QString shown = creator->transcriptText();
        check("the cheat creator shows the wish and sends the recipe",
              asked && shown.contains("Create a cheat: Infinite health") && !shown.contains("hunt_value") &&
                  shown.contains("What does the game show") && body.find("Create a cheat for Smoke Game") != std::string::npos &&
                  body.find("hunt_value start") != std::string::npos,
              shown.right(300));
        check("an empty wish starts nothing", !creator->startCheatCreator("   ", "Smoke Game"));
        delete creator;
    }

    // The cheat creator from wish to working cheat, with a scripted model: it
    // hunts the value the "game" shows, follows it through a change, records
    // it, freezes it (asking first), and the table gets a cheat that holds.
    {
        char goldAddress[32];
        std::snprintf(goldAddress, sizeof goldAddress, "0x%lx", static_cast<unsigned long>(reinterpret_cast<uintptr_t>(&g_gold)));
        auto gold = [&] {
            int32_t v = 0;
            (void)ce::os::LinuxProcessHandle(child).read(reinterpret_cast<uintptr_t>(&g_gold), &v, sizeof v);
            return v;
        };
        auto setGold = [&](int32_t v) {
            (void)ce::os::LinuxProcessHandle(child).write(reinterpret_cast<uintptr_t>(&g_gold), &v, sizeof v);
        };
        const std::vector<std::string> script = {
            R"({"content":[{"type":"text","text":"What does the game show for your gold now?"}]})",
            R"({"content":[{"type":"tool_use","id":"g1","name":"hunt_value","input":{"action":"start","value":"1234567"}}]})",
            R"({"content":[{"type":"text","text":"Spend some gold and tell me the new number."}]})",
            R"({"content":[{"type":"tool_use","id":"g2","name":"hunt_value","input":{"action":"refine","value":"1200000"}}]})",
            R"({"content":[{"type":"tool_use","id":"g3","name":"add_record","input":{"address":")" + std::string(goldAddress) +
                R"(","type":"i32","description":"Lots of money"}}]})",
            R"({"content":[{"type":"tool_use","id":"g4","name":"set_frozen","input":{"index":0,"frozen":true,"value":"9999999"}}]})",
            R"({"content":[{"type":"text","text":"Your gold stays at 9999999. Add to address list puts it in your table."}]})",
        };
        std::vector<std::string> sent;
        std::mutex sentLock;
        std::atomic<size_t> step{0};
        auto* creator = new ce::gui::AgentPanel;
        creator->setTarget(child, "agent-smoke-child");
        std::vector<ce::CheatEntry> table;
        creator->setTableSink([&](const std::vector<ce::CheatEntry>& entries) { table = entries; });
        creator->setTransportForTesting([&](const ce::ChatHttpRequest& request) {
            { std::lock_guard lock(sentLock); sent.push_back(request.body); }
            const size_t i = step++;
            return i < script.size() ? ce::ChatHttpResponse{200, script[i], {}} : ce::ChatHttpResponse{500, "{}", {}};
        });
        bool done = false;
        QObject::connect(creator, &ce::gui::AgentPanel::turnFinished, [&](bool) { done = true; });
        // 1: the wish; the model asks what the game shows.
        const bool asked = creator->startCheatCreator("Lots of money", "Smoke Game") && waitFor([&] { return done; });
        // 2: the user answers; the model starts the hunt and asks for a change.
        done = false;
        creator->send("1234567");
        const bool started = waitFor([&] { return done; });
        std::string huntStart;
        { std::lock_guard lock(sentLock); if (sent.size() >= 3) huntStart = sent[2]; }
        // 3: the game spends gold; the user says the new number. The model
        // narrows to the address, records it and freezes it after asking.
        setGold(1200000);
        done = false;
        creator->send("1200000 now");
        const bool asksFreeze = waitFor([&] { return creator->approvalPending(); }) &&
                                creator->approvalText().contains("Freeze", Qt::CaseInsensitive);
        std::string refined;
        { std::lock_guard lock(sentLock); if (sent.size() >= 5) refined = sent[4]; }
        creator->answerApproval(true);
        const bool finishedRun = waitFor([&] { return done; });
        // The game spends again: the freeze puts the value back.
        setGold(5);
        const bool holds = waitFor([&] { return gold() == 9999999; }, 3000);
        QPushButton* add = nullptr;
        for (auto* button : creator->findChildren<QPushButton*>()) if (button->text() == "Add to address list") add = button;
        if (add) add->click();
        const std::string addressText = std::to_string(reinterpret_cast<uintptr_t>(&g_gold));
        check("the cheat creator hunts the value through a change", asked && started &&
                  huntStart.find("hunt_value") != std::string::npos &&
                  (refined.find(goldAddress + 2) != std::string::npos || refined.find(addressText) != std::string::npos),
              QString::fromStdString(refined.substr(0, 400)));
        check("it freezes the cheat only after asking, and the freeze holds", asksFreeze && finishedRun && holds,
              QString::number(gold()));
        check("the table receives the cheat under the wish's name",
              table.size() == 1 && table[0].description == "Lots of money",
              QString::number(table.size()));
        delete creator;
    }

    std::printf("── API key origins ──\n");
    using ce::gui::agentKeyRefusal;
    using ce::gui::agentOrigin;
    check("origins are normalized", agentOrigin(true, "HTTPS://API.OpenAI.com:443/v1/") == "https://api.openai.com" &&
          agentOrigin(false, "") == "https://api.anthropic.com" && agentOrigin(true, "http://localhost:11434/v1") == "http://localhost:11434",
          agentOrigin(true, "HTTPS://API.OpenAI.com:443/v1/"));
    check("a key saved before origins were kept goes to the provider's own API",
          agentKeyRefusal(false, "", "").isEmpty() && agentKeyRefusal(false, "https://api.anthropic.com/", "").isEmpty());
    check("a key is not sent to another address",
          agentKeyRefusal(false, "https://proxy.example.com", "").contains("is for https://api.anthropic.com") &&
          !agentKeyRefusal(true, "http://127.0.0.1:11434/v1", "http://localhost:11434").isEmpty());
    check("a key is not sent over plain http to another computer",
          agentKeyRefusal(true, "http://example.com/v1", "http://example.com").contains("https"));
    check("a key saved for a local server goes there",
          agentKeyRefusal(true, "http://localhost:11434/v1", agentOrigin(true, "http://localhost:11434/v1")).isEmpty() &&
          agentKeyRefusal(true, "http://[::1]:8080/v1", agentOrigin(true, "http://[::1]:8080")).isEmpty());

    // A model server on this computer is used, with no key, until a provider
    // is picked in Settings: a stand-in that lists one chat model.
    {
        QTcpServer server;
        server.listen(QHostAddress::LocalHost);
        QObject::connect(&server, &QTcpServer::newConnection, [&server] {
            QTcpSocket* client = server.nextPendingConnection();
            QObject::connect(client, &QTcpSocket::readyRead, client, [client] {
                const QByteArray request = client->readAll();
                const QByteArray body = request.contains("GET /v1/models")
                    ? R"({"data":[{"id":"text-embedding-nomic"},{"id":"qwen/qwen3.8-27b"}]})" : "{}";
                client->write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " +
                              QByteArray::number(body.size()) + "\r\nConnection: close\r\n\r\n" + body);
                client->disconnectFromHost();
            });
        });
        qputenv("WOLFCE_LOCAL_MODEL_PORTS", "1," + QByteArray::number(server.serverPort()));
        const QByteArray anthropic = qgetenv("ANTHROPIC_API_KEY"), openai = qgetenv("OPENAI_API_KEY");
        qunsetenv("ANTHROPIC_API_KEY");
        qunsetenv("OPENAI_API_KEY");
        QSettings settings;
        const QVariant provider = settings.value("agent/provider");
        settings.remove("agent/provider");
        settings.remove("agent/anthropic/keyStored");
        settings.remove("agent/openai-compatible/keyStored");
        const ce::gui::AgentConfig local = ce::gui::loadAgentConfig();
        QString source;
        check("a model on this computer is used when no provider is picked and no key is set",
              local.provider.kind == ce::ChatProviderKind::OpenAiCompatible && local.account == "local" &&
                  local.provider.model == "qwen/qwen3.8-27b" &&
                  QString::fromStdString(local.provider.baseUrl).endsWith(QString(":%1/v1").arg(server.serverPort())) &&
                  !ce::gui::agentApiKey(local, &source, nullptr),
              QString::fromStdString(local.provider.model) + " " + QString::fromStdString(local.provider.baseUrl));
        settings.setValue("agent/provider", 0);
        check("a provider picked in Settings wins", ce::gui::loadAgentConfig().account == "anthropic");
        if (provider.isValid()) settings.setValue("agent/provider", provider); else settings.remove("agent/provider");
        if (!anthropic.isEmpty()) qputenv("ANTHROPIC_API_KEY", anthropic);
        if (!openai.isEmpty()) qputenv("OPENAI_API_KEY", openai);
        qunsetenv("WOLFCE_LOCAL_MODEL_PORTS");
    }

    delete panel;   // closes the worker thread cleanly
    kill(child, SIGKILL);
    waitpid(child, nullptr, 0);
    std::printf("GUI_AGENT_SMOKE_RESULT=%s failed=%d\n", failures ? "FAILED" : "PASSED", failures);
    return failures ? 1 : 0;
}
