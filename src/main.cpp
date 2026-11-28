#include "mainwindow.h"
#include "authmanager.h"

#include <QApplication>
#include <QInputDialog>
#include <QMessageBox>
#include <QDir>
#include <QStandardPaths>
#include <QLineEdit>

int main(int argc, char* argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName("PassAnalyzer");

    QString dataPath = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    QDir().mkpath(dataPath);

    AuthManager auth(dataPath + "/account.bin");

    if (!auth.isConfigured())
    {
        bool ok = false;

        QString first = QInputDialog::getText(
            nullptr,
            "Первый запуск",
            "Создайте мастер-пароль:",
            QLineEdit::Password,
            "",
            &ok
        );

        if (!ok || first.isEmpty())
        {
            return 0;
        }

        QString second = QInputDialog::getText(
            nullptr,
            "Подтверждение",
            "Повторите мастер-пароль:",
            QLineEdit::Password,
            "",
            &ok
        );

        if (!ok || first != second)
        {
            QMessageBox::warning(nullptr, "Ошибка", "Пароли не совпадают.");
            return 0;
        }

        if (!auth.createPassword(first))
        {
            QMessageBox::critical(
                nullptr,
                "Ошибка",
                "Не удалось сохранить данные учётной записи."
            );
            return 1;
        }
    }
    else
    {
        bool ok = false;

        QString password = QInputDialog::getText(
            nullptr,
            "Вход",
            "Введите мастер-пароль:",
            QLineEdit::Password,
            "",
            &ok
        );

        if (!ok || !auth.verifyPassword(password))
        {
            QMessageBox::warning(nullptr, "Вход", "Неверный мастер-пароль.");
            return 0;
        }
    }

    MainWindow window(dataPath);
    window.show();

    return app.exec();
}