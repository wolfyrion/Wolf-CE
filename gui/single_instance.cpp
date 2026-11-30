#include "gui/single_instance.hpp"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>
#include <QSettings>

#include <unistd.h>

namespace ce::gui {

QString singleInstanceName() {
    const QByteArray config = QSettings().fileName().toUtf8();
    const QByteArray hash = QCryptographicHash::hash(config, QCryptographicHash::Sha1).toHex().left(12);
    return QStringLiteral("wolfce-%1-%2").arg(getuid()).arg(QString::fromLatin1(hash));
}

bool handOverToRunningInstance(const QStringList& args) {
    QLocalSocket socket;
    socket.connectToServer(singleInstanceName());
    if (!socket.waitForConnected(1000)) return false;
    QJsonArray list;
    for (const QString& a : args) list.append(a);
    socket.write(QJsonDocument(list).toJson(QJsonDocument::Compact) + "\n");
    if (!socket.waitForBytesWritten(2000)) return false;
    // Wait for "done" (for --launch: the game ended), or the running Wolf CE closing.
    const bool launch = args.contains(QStringLiteral("--launch"));
    QByteArray reply;
    while (socket.state() == QLocalSocket::ConnectedState) {
        if (!socket.waitForReadyRead(launch ? -1 : 5000)) break;
        reply += socket.readAll();
        if (reply.contains("done")) break;
    }
    return true;
}

SingleInstanceServer::SingleInstanceServer(QObject* parent) : QObject(parent) {}

bool SingleInstanceServer::listen() {
    server_ = new QLocalServer(this);
    server_->setSocketOptions(QLocalServer::UserAccessOption);   // only this user can connect
    const QString name = singleInstanceName();
    if (!server_->listen(name)) {
        // A socket left by a Wolf CE that crashed: nobody answers on it.
        QLocalSocket probe;
        probe.connectToServer(name);
        if (probe.waitForConnected(300)) return false;   // a live Wolf CE has it
        QLocalServer::removeServer(name);
        if (!server_->listen(name)) return false;
    }
    connect(server_, &QLocalServer::newConnection, this, [this]() {
        while (QLocalSocket* socket = server_->nextPendingConnection()) {
            connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
            connect(socket, &QLocalSocket::readyRead, this, [this, socket]() {
                if (!socket->canReadLine()) {
                    if (socket->bytesAvailable() > 64 * 1024) socket->abort();   // no line that long
                    return;
                }
                const QJsonDocument doc = QJsonDocument::fromJson(socket->readLine(64 * 1024).trimmed());
                QStringList args;
                for (const auto& v : doc.array()) args << v.toString();
                QPointer<QLocalSocket> guard(socket);
                auto done = [guard]() {
                    if (!guard) return;
                    guard->write("done\n");
                    guard->flush();
                    guard->disconnectFromServer();
                };
                if (onSecondStart) onSecondStart(args, done);
                else done();
            });
        }
    });
    return true;
}

} // namespace ce::gui
