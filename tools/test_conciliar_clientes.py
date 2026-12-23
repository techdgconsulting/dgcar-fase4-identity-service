import unittest
import tempfile
from pathlib import Path
from conciliar_clientes import conciliar, cpf_normalizado, ler_csv


class ConciliacaoTest(unittest.TestCase):
    def test_validacao_cpf(self):
        self.assertEqual('52998224725', cpf_normalizado('529.982.247-25'))
        self.assertIsNone(cpf_normalizado('111.111.111-11'))
        self.assertIsNone(cpf_normalizado('529.982.247-26'))

    def test_divergencias_e_relatorio_sem_documentos(self):
        clientes = [(2, {'cliente_id': '1', 'documento': '529.982.247-25'}),
                    (3, {'cliente_id': '2', 'documento': '11144477735'}),
                    (4, {'cliente_id': '3', 'documento': ''})]
        contas = [(2, {'cliente_id': '1', 'login': '52998224725'}),
                  (3, {'cliente_id': '2', 'login': '52998224725'}),
                  (4, {'cliente_id': '3', 'login': '11144477735'}),
                  (5, {'cliente_id': '4', 'login': '529.982.247-25'})]
        resposta = conciliar(clientes, contas)
        self.assertEqual(['CONTA_DUPLICADA', 'CONTA_DUPLICADA', 'DOCUMENTO_CLIENTE_INVALIDO_OU_AUSENTE', 'LOGIN_NAO_E_CPF_CANONICO'], [r['resultado'] for r in resposta])
        self.assertNotIn('52998224725', str(resposta))

    def test_correspondencia_divergencia_e_cliente_ausente(self):
        clientes = [(2, {'cliente_id': '1', 'documento': '52998224725'}), (3, {'cliente_id': '2', 'documento': '11144477735'})]
        self.assertEqual('CONCILIADO', conciliar(clientes, [(2, {'cliente_id': '1', 'login': '52998224725'})])[0]['resultado'])
        self.assertEqual('CPF_DIVERGENTE', conciliar(clientes, [(2, {'cliente_id': '2', 'login': '52998224725'})])[0]['resultado'])
        self.assertEqual('CLIENTE_NAO_ENCONTRADO', conciliar(clientes, [(2, {'cliente_id': '3', 'login': '52998224725'})])[0]['resultado'])

    def test_cliente_duplicado_invalida_exportacao(self):
        with self.assertRaises(ValueError):
            conciliar([(2, {'cliente_id': '01', 'documento': ''}), (3, {'cliente_id': '1', 'documento': ''})], [])

    def test_csv_recusa_colunas_adicionais_e_linhas_incompletas(self):
        with tempfile.TemporaryDirectory() as diretorio:
            arquivo = Path(diretorio) / 'teste.csv'
            arquivo.write_text('cliente_id,login,senha_hash\n1,52998224725,x\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                ler_csv(arquivo, {'cliente_id', 'login'})
            arquivo.write_text('cliente_id,login\n1\n', encoding='utf-8')
            with self.assertRaises(ValueError):
                ler_csv(arquivo, {'cliente_id', 'login'})


if __name__ == '__main__':
    unittest.main()
