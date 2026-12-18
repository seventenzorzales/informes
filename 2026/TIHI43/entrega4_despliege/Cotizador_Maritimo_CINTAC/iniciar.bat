@echo off
title Cotizador Maritimo CINTAC - COMEX
echo Verificando dependencias...
python -m pip install -r requirements.txt --quiet
echo Iniciando servidor en http://127.0.0.1:5000 ...
start http://127.0.0.1:5000
python app.py
pause