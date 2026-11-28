#include "mainwindow.h"
#include "passwordanalyzer.h"

#include <QTabWidget>
#include <QWidget>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QFormLayout>
#include <QLineEdit>
#include <QLabel>
#include <QPushButton>
#include <QPlainTextEdit>
#include <QTableWidget>
#include <QHeaderView>
#include <QFileDialog>
#include <QMessageBox>
#include <QInputDialog>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>

MainWindow::MainWindow(const QString& dataPath, QWidget *parent)
    : QMainWindow(parent), m_dataPath(dataPath), m_records(dataPath + "/records.bin")
{
    setWindowTitle("PassAnalyzer — анализ стойкости парольных фраз");
    resize(1000, 650);
    QString error;
    if (!m_records.load(&error))
        QMessageBox::warning(this, "История", error);
    if (QFile::exists(dataPath + "/wordlist.txt"))
        m_dictionary.loadFromFile(dataPath + "/wordlist.txt");
    createInterface();
    if (m_dictionary.size() > 0)
        m_dictionaryInfo->setText(QString("Загружено уникальных записей: %1\nФайл: %2")
                                  .arg(m_dictionary.size()).arg(dataPath + "/wordlist.txt"));
    refreshRecords();
}

void MainWindow::createInterface()
{
    m_tabs = new QTabWidget(this);
    createAnalysisTab();
    createDictionaryTab();
    createHistoryTab();
    setCentralWidget(m_tabs);
}

void MainWindow::createAnalysisTab()
{
    QWidget *tab = new QWidget;
    QVBoxLayout *layout = new QVBoxLayout(tab);

    QLabel *heading = new QLabel("Анализ парольной фразы");
    QFont font = heading->font(); font.setPointSize(16); font.setBold(true);
    heading->setFont(font);
    layout->addWidget(heading);

    QFormLayout *form = new QFormLayout;
    m_passwordEdit = new QLineEdit;
    m_passwordEdit->setEchoMode(QLineEdit::Password);
    m_passwordEdit->setPlaceholderText("Введите парольную фразу");
    form->addRow("Парольная фраза:", m_passwordEdit);

    m_titleEdit = new QLineEdit;
    m_titleEdit->setPlaceholderText("Например: личная учётная запись");
    form->addRow("Название проверки:", m_titleEdit);
    layout->addLayout(form);

    QPushButton *analyzeButton = new QPushButton("Проверить стойкость");
    connect(analyzeButton, &QPushButton::clicked, this, &MainWindow::analyzePassword);
    layout->addWidget(analyzeButton);

    m_resultLabel = new QLabel("Результат анализа появится здесь.");
    m_resultLabel->setWordWrap(true);
    layout->addWidget(m_resultLabel);

    m_entropyLabel = new QLabel;
    layout->addWidget(m_entropyLabel);

    m_recommendations = new QPlainTextEdit;
    m_recommendations->setReadOnly(true);
    m_recommendations->setPlaceholderText("Рекомендации");
    layout->addWidget(m_recommendations);

    layout->addStretch();
    m_tabs->addTab(tab, "Анализ");
}

void MainWindow::createDictionaryTab()
{
    QWidget *tab = new QWidget;
    QVBoxLayout *layout = new QVBoxLayout(tab);
    QLabel *heading = new QLabel("Локальный словарь распространённых паролей");
    QFont font = heading->font(); font.setPointSize(15); font.setBold(true);
    heading->setFont(font);
    layout->addWidget(heading);

    m_dictionaryInfo = new QLabel("Словарь не загружен. Выберите текстовый файл UTF-8.");
    m_dictionaryInfo->setWordWrap(true);
    layout->addWidget(m_dictionaryInfo);

    QPushButton *loadButton = new QPushButton("Загрузить словарь");
    connect(loadButton, &QPushButton::clicked, this, &MainWindow::loadDictionary);
    layout->addWidget(loadButton);
    layout->addStretch();
    m_tabs->addTab(tab, "Словарь");
}

void MainWindow::createHistoryTab()
{
    QWidget *tab = new QWidget;
    QVBoxLayout *layout = new QVBoxLayout(tab);

    QHBoxLayout *buttons = new QHBoxLayout;
    QPushButton *refresh = new QPushButton("Обновить");
    QPushButton *search = new QPushButton("Поиск по ID");
    QPushButton *edit = new QPushButton("Изменить название");
    QPushButton *remove = new QPushButton("Удалить");
    QPushButton *exportButton = new QPushButton("Сохранить слабые записи");
    buttons->addWidget(refresh);
    buttons->addWidget(search);
    buttons->addWidget(edit);
    buttons->addWidget(remove);
    buttons->addWidget(exportButton);
    layout->addLayout(buttons);

    connect(refresh, &QPushButton::clicked, this, &MainWindow::refreshRecords);
    connect(search, &QPushButton::clicked, this, &MainWindow::searchRecord);
    connect(edit, &QPushButton::clicked, this, &MainWindow::editSelectedRecord);
    connect(remove, &QPushButton::clicked, this, &MainWindow::deleteSelectedRecord);
    connect(exportButton, &QPushButton::clicked, this, &MainWindow::exportWeakRecords);

    m_table = new QTableWidget;
    m_table->setColumnCount(8);
    m_table->setHorizontalHeaderLabels({"ID", "Название", "Длина", "Энтропия, бит",
                                        "Оценка", "В словаре", "Дата", "SHA-256"});
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_table->horizontalHeader()->setStretchLastSection(true);
    QHBoxLayout *filterLayout = new QHBoxLayout;
    filterLayout->addWidget(new QLabel("Фильтр по названию:"));
    m_filterEdit = new QLineEdit;
    m_filterEdit->setPlaceholderText("Введите часть названия");
    filterLayout->addWidget(m_filterEdit);
    layout->addLayout(filterLayout);

    m_table->setSortingEnabled(true);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(m_table);
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this](const QString& text) {
        for (int row = 0; row < m_table->rowCount(); ++row) {
            bool match = m_table->item(row, 1)->text().contains(text, Qt::CaseSensitive);
            m_table->setRowHidden(row, !match);
        }
    });
    m_tabs->addTab(tab, "История");
}

void MainWindow::analyzePassword()
{
    QString phrase = m_passwordEdit->text();
    if (phrase.isEmpty()) {
        QMessageBox::information(this, "Анализ", "Введите парольную фразу.");
        return;
    }

    PasswordAnalyzer analyzer;
    m_lastResult = analyzer.analyze(phrase, m_dictionary.contains(phrase));
    m_hasResult = true;

    m_resultLabel->setText("Стойкость: " + m_lastResult.verdict
        + (m_lastResult.dictionaryMatch ? "\nВНИМАНИЕ: точное совпадение со словарём!" : ""));
    m_entropyLabel->setText(QString("Длина: %1 символов; алфавит: %2 символов; энтропийная оценка: %3 бит")
        .arg(m_lastResult.length).arg(m_lastResult.alphabetSize)
        .arg(m_lastResult.entropy, 0, 'f', 2));

    m_recommendations->setPlainText(m_lastResult.recommendations.join("\n"));

    QString title = m_titleEdit->text().trimmed();
    if (title.isEmpty()) title = "Проверка " + QDateTime::currentDateTime().toString("dd.MM.yyyy hh:mm");
    m_records.add(title, m_lastResult);
    QString error;
    if (!m_records.save(&error))
        QMessageBox::warning(this, "Сохранение", "Не удалось сохранить историю: " + error);
    refreshRecords();

    // Не оставляем введённую парольную фразу в поле после анализа.
    m_passwordEdit->clear();
}

void MainWindow::loadDictionary()
{
    QString fileName = QFileDialog::getOpenFileName(this, "Выберите словарь", QString(),
                                                    "Текстовые файлы (*.txt);;Все файлы (*)");
    if (fileName.isEmpty()) return;
    QString error;
    if (!m_dictionary.loadFromFile(fileName, &error)) {
        QMessageBox::warning(this, "Словарь", "Не удалось загрузить файл: " + error);
        return;
    }
    QString savedDictionary = m_dataPath + "/wordlist.txt";
    if (QFileInfo(fileName).absoluteFilePath() != QFileInfo(savedDictionary).absoluteFilePath()) {
        QFile::remove(savedDictionary);
        QFile::copy(fileName, savedDictionary);
    }
    m_dictionaryInfo->setText(QString("Загружено уникальных записей: %1\nФайл: %2")
                              .arg(m_dictionary.size()).arg(fileName));
    QMessageBox::information(this, "Словарь", "Словарь успешно загружен.");
}

void MainWindow::refreshRecords()
{
    m_table->setSortingEnabled(false);
    m_table->setRowCount(0);
    const auto& list = m_records.records();
    for (int i = 0; i < list.size(); ++i) {
        const auto& r = list[i];
        int row = m_table->rowCount();
        m_table->insertRow(row);
        m_table->setItem(row, 0, new QTableWidgetItem(QString::number(r.id)));
        m_table->setItem(row, 1, new QTableWidgetItem(r.title));
        m_table->setItem(row, 2, new QTableWidgetItem(QString::number(r.length)));
        m_table->setItem(row, 3, new QTableWidgetItem(QString::number(r.entropy, 'f', 2)));
        m_table->setItem(row, 4, new QTableWidgetItem(QString::number(r.score)));
        m_table->setItem(row, 5, new QTableWidgetItem(r.dictionaryMatch ? "Да" : "Нет"));
        m_table->setItem(row, 6, new QTableWidgetItem(r.date.toString("dd.MM.yyyy hh:mm")));
        m_table->setItem(row, 7, new QTableWidgetItem(r.hash));
    }
    m_table->setSortingEnabled(true);
    if (m_filterEdit) {
        QString filter = m_filterEdit->text();
        for (int row = 0; row < m_table->rowCount(); ++row)
            m_table->setRowHidden(row, !m_table->item(row, 1)->text().contains(filter, Qt::CaseSensitive));
    }
}

void MainWindow::deleteSelectedRecord()
{
    int row = m_table->currentRow();
    if (row < 0) return;
    quint32 id = m_table->item(row, 0)->text().toUInt();
    if (QMessageBox::question(this, "Удаление", "Удалить выбранную запись?") != QMessageBox::Yes) return;
    m_records.remove(id);
    QString error;
    if (!m_records.save(&error)) QMessageBox::warning(this, "Ошибка", error);
    refreshRecords();
}

void MainWindow::editSelectedRecord()
{
    int row = m_table->currentRow();
    if (row < 0) return;
    quint32 id = m_table->item(row, 0)->text().toUInt();
    bool ok = false;
    QString title = QInputDialog::getText(this, "Изменение записи", "Новое название:",
        QLineEdit::Normal, m_table->item(row, 1)->text(), &ok);
    if (!ok || title.trimmed().isEmpty()) return;
    m_records.updateTitle(id, title.trimmed());
    QString error;
    if (!m_records.save(&error)) QMessageBox::warning(this, "Ошибка", error);
    refreshRecords();
}

void MainWindow::searchRecord()
{
    bool ok = false;
    uint id = QInputDialog::getInt(this, "Поиск", "Введите ID записи:", 1, 1, 2147483647, 1, &ok);
    if (!ok) return;
    AnalysisRecord record;
    if (!m_records.findById(id, record)) {
        QMessageBox::information(this, "Поиск", "Запись не найдена.");
        return;
    }
    for (int row = 0; row < m_table->rowCount(); ++row) {
        if (m_table->item(row, 0)->text().toUInt() == id) {
            m_table->selectRow(row);
            m_table->scrollToItem(m_table->item(row, 0));
            return;
        }
    }
}

void MainWindow::exportWeakRecords()
{
    QString fileName = QFileDialog::getSaveFileName(this, "Сохранить выборку",
        m_dataPath + "/selected.bin", "Бинарные файлы (*.bin)");
    if (fileName.isEmpty()) return;
    if (!m_records.saveWeakRecords(fileName, 1))
        QMessageBox::warning(this, "Экспорт", "Не удалось сформировать файл выборки.");
    else
        QMessageBox::information(this, "Экспорт", "Файл слабых записей успешно сформирован.");
}
