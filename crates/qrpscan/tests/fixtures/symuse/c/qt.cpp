#include <QCryptographicHash>
namespace x {
class A { QByteArray hash(QCryptographicHash::Algorithm a); };
QByteArray f() {
  QCryptographicHash h(QCryptographicHash::Sha256); //~ SHA-256
  return QCryptographicHash::hash(d, QCryptographicHash::Md5); //~ MD5
}
}
