#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include "dictionarymanager.h"
#include "recordmanager.h"

#include <QMainWindow>

class QLineEdit;
class QLabel;
class QTableWidget;
class QTabWidget;
class QPlainTextEdit;
class QCheckBox;
class PwnedChecker;

class MainWindow : public QMainWindow
{
    Q_OBJECT

public:
    explicit MainWindow(const QString& dataPath, QWidget* parent = nullptr);

private slots:
    void analyzePassword();
    void loadDictionary();
    void refreshRecords();
    void deleteSelectedRecord();
    void editSelectedRecord();
    void searchRecord();
    void exportWeakRecords();

private:
    void createInterface();
    void createAnalysisTab();
    void createDictionaryTab();
    void createHistoryTab();
    void showRecord(const AnalysisRecord& record, int row);

    QString m_dataPath;
    DictionaryManager m_dictionary;
    RecordManager m_records;
    PwnedChecker* m_pwnedChecker = nullptr;
    AnalysisResult m_lastResult;
    bool m_hasResult = false;

    QTabWidget* m_tabs = nullptr;
    QLineEdit* m_passwordEdit = nullptr;
    QLineEdit* m_titleEdit = nullptr;
    QLabel* m_resultLabel = nullptr;
    QLabel* m_entropyLabel = nullptr;
    QPlainTextEdit* m_recommendations = nullptr;
    QLabel* m_dictionaryInfo = nullptr;
    QTableWidget* m_table = nullptr;
    QLineEdit* m_filterEdit = nullptr;
    QCheckBox* m_checkOnline = nullptr;
};

#endif