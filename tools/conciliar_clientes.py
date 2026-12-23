"""Compara exportações autorizadas do Customer e do Identity sem expor CPFs no relatório."""

import argparse
import csv
import json
import sys
from collections import Counter


def cpf_normalizado(valor):
    if valor is None or len(valor) > 120:
        return None
    cpf = ''.join(c for c in valor if '0' <= c <= '9')
    if len(cpf) != 11 or len(set(cpf)) == 1:
        return None
    for tamanho in (9, 10):
        valor_digito = sum(int(cpf[i]) * (tamanho + 1 - i) for i in range(tamanho)) * 10 % 11
        if (0 if valor_digito == 10 else valor_digito) != int(cpf[tamanho]):
            return None
    return cpf


def ler_csv(caminho, obrigatorias):
    with open(caminho, encoding='utf-8-sig', newline='') as arquivo:
        leitor = csv.DictReader(arquivo)
        if leitor.fieldnames is None or len(leitor.fieldnames) != len(set(leitor.fieldnames)) or set(leitor.fieldnames) != obrigatorias:
            raise ValueError('Cabeçalho ausente, duplicado ou inválido')
        linhas = []
        for numero, linha in enumerate(leitor, start=2):
            if None in linha or any(linha.get(campo) is None for campo in obrigatorias):
                raise ValueError(f'Linha {numero} incompleta ou com colunas extras')
            linhas.append((numero, linha))
        return linhas


def conciliar(clientes, contas):
    por_id = {}
    documentos = Counter()
    for _, linha in clientes:
        identificador = linha['cliente_id'].strip()
        documento = cpf_normalizado(linha['documento'])
        if not identificador.isascii() or not identificador.isdigit() or int(identificador) <= 0:
            raise ValueError('Identificador de cliente inválido na exportação Customer')
        identificador = str(int(identificador))
        if identificador in por_id:
            raise ValueError('Identificador de cliente duplicado na exportação Customer')
        por_id[identificador] = documento
        if documento:
            documentos[documento] += 1
    logins = Counter(cpf_normalizado(linha['login']) for _, linha in contas)
    vinculos = Counter(str(int(linha['cliente_id'].strip())) for _, linha in contas
                       if linha['cliente_id'].strip().isascii() and linha['cliente_id'].strip().isdigit() and int(linha['cliente_id'].strip()) > 0)
    resultado = []
    for numero, linha in contas:
        identificador = linha['cliente_id'].strip()
        login = cpf_normalizado(linha['login'])
        motivo = None
        if not identificador.isascii() or not identificador.isdigit() or int(identificador) <= 0:
            motivo = 'CLIENTE_ID_INVALIDO'
        else:
            identificador = str(int(identificador))
            if not login or linha['login'].strip() != login:
                motivo = 'LOGIN_NAO_E_CPF_CANONICO'
            elif logins[login] > 1 or vinculos[identificador] > 1:
                motivo = 'CONTA_DUPLICADA'
            elif identificador not in por_id:
                motivo = 'CLIENTE_NAO_ENCONTRADO'
            elif por_id[identificador] is None:
                motivo = 'DOCUMENTO_CLIENTE_INVALIDO_OU_AUSENTE'
            elif documentos[por_id[identificador]] > 1:
                motivo = 'DOCUMENTO_CLIENTE_DUPLICADO'
            elif login != por_id[identificador]:
                motivo = 'CPF_DIVERGENTE'
        resultado.append({'linha_identity': numero, 'resultado': motivo or 'CONCILIADO'})
    return resultado


def main():
    parser = argparse.ArgumentParser(description='Compara CSVs de cliente e contas de cliente, sem imprimir documentos.')
    parser.add_argument('--customer', required=True, help='CSV com cliente_id e documento')
    parser.add_argument('--identity', required=True, help='CSV contendo apenas contas CLIENTE, com cliente_id e login')
    args = parser.parse_args()
    try:
        resultado = conciliar(ler_csv(args.customer, {'cliente_id', 'documento'}), ler_csv(args.identity, {'cliente_id', 'login'}))
    except (OSError, UnicodeError, csv.Error, ValueError) as exc:
        print(f'Não foi possível conciliar: {exc.__class__.__name__}', file=sys.stderr)
        return 2
    print(json.dumps({'contas': len(resultado), 'divergencias': sum(r['resultado'] != 'CONCILIADO' for r in resultado), 'resultados': resultado}, ensure_ascii=False, indent=2))
    return 1 if any(r['resultado'] != 'CONCILIADO' for r in resultado) else 0


if __name__ == '__main__':
    sys.exit(main())
