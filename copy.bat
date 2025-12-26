@echo off
:: 1. Imposta qui il percorso della tua cartella di destinazione
set "destinazione=C:\xampp\htdocs\snh-project"

:: 2. Crea la cartella di destinazione se non esiste
if not exist "%destinazione%" mkdir "%destinazione%"

echo Inizio copia ricorsiva da: %cd%
echo Destinazione impostata: %destinazione%
echo ---------------------------------------------------

:: Usiamo ROBOCOPY per la massima affidabilità:
:: /E      : Copia tutte le sottocartelle (comprese quelle vuote)
:: /Z      : Modalità restartable (sicura in caso di interruzione)
:: /R:2    : Riprova 2 volte in caso di errore (es. file occupato)
:: /W:5    : Aspetta 5 secondi tra i tentativi
:: /XF     : Esclude lo script stesso dalla copia (opzionale ma consigliato)

robocopy . "%destinazione%" /E /Z /R:2 /W:5 /XF "%~nx0"

echo ---------------------------------------------------
echo Copia completata con successo!
pause