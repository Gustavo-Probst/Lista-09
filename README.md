# Segurança da Informação — FURB
**Lista de Exercícios: Criptografia Assimétrica**
Prof. Gilvan Justino | Participantes: Gustavo H. Probst ↔ Felipe Behling

---

## Como Executar

### Pré-requisito
JDK 11+ instalado. Compile na raiz do projeto:

```bash
# Compilar todos os exercícios
javac -encoding UTF-8 src/Exercicio1.java src/Exercicio2.java src/Exercicio3.java -d .

# Executar cada exercício (sempre nesta ordem)
java Exercicio1   # Setup + Questão 1
java Exercicio2   # Questão 3 (depende das chaves geradas pelo Exercicio1)
java Exercicio3   # Questão 4 (depende das chaves geradas pelo Exercicio1)
```

### Estrutura de diretórios gerada automaticamente
```
projeto/
├── src/
│   ├── Exercicio1.java
│   ├── Exercicio2.java
│   └── Exercicio3.java
├── keys/                             ← gerado pelo Exercicio1
│   ├── gustavo_public.key
│   ├── gustavo_private.key
│   ├── felipe_public.key
│   └── felipe_private.key
├── input/                            ← coloque aqui arquivos reais
│   ├── imagem_gustavo.png            (ou .jpg — substitua o simulado)
│   └── documento_gustavo.txt
└── output/                           ← gerado pelos exercícios
    ├── mensagem_cifrada_gustavo_para_felipe.enc
    ├── imagem_cifrada.aes
    ├── envelope_digital.env
    ├── imagem_decifrada.png
    ├── documento_gustavo.sig
    └── documento_adulterado.txt
```

> **Dica para o AVA:** substitua `input/imagem_gustavo.png` por uma imagem PNG/JPG real antes
> de executar o Exercicio2 para apresentar arquivos mais ilustrativos.

---

## Convenção de Nomenclatura das Chaves

| Arquivo                 | Formato       | Dono    | Compartilhada? |
|-------------------------|---------------|---------|----------------|
| `gustavo_public.key`    | X.509 DER     | Gustavo | ✅ Sim          |
| `gustavo_private.key`   | PKCS#8 DER    | Gustavo | ❌ Nunca        |
| `felipe_public.key`     | X.509 DER     | Felipe  | ✅ Sim          |
| `felipe_private.key`    | PKCS#8 DER    | Felipe  | ❌ Nunca        |

---

## Questão 2 — Resposta Teórica

### Enunciado
> *"Tente criptografar o arquivo PDF deste exercício. Qual o comportamento do programa? Explique o porquê deste comportamento."*

---

### O que acontece

Ao tentar cifrar o arquivo PDF diretamente com RSA usando o código do `Exercicio1`,
o programa lança a seguinte exceção em tempo de execução:

```
javax.crypto.IllegalBlockSizeException: Data must not be longer than 245 bytes
    at com.sun.crypto.provider.RSACipher.doFinal(RSACipher.java:...)
```

A execução é **abortada imediatamente** — nenhum dado é cifrado.

---

### Por que isso acontece — Explicação Técnica

#### 1. RSA é um cifrador de bloco único e tamanho fixo

O RSA não é um cifrador de fluxo: ele opera matematicamente sobre **um único número inteiro**
que deve ser **menor do que o módulo** `n` da chave. Para RSA-2048:

```
módulo n = 2048 bits = 256 bytes
```

O plaintext deve ser representável como um inteiro menor que `n`.

#### 2. O padding PKCS#1 v1.5 consome bytes adicionais

O padding `PKCS1Padding` acrescenta uma estrutura obrigatória ao bloco:

```
[ 0x00 | 0x02 | PS (≥ 8 bytes aleatórios) | 0x00 | mensagem ]
  \_______________________/
         11 bytes de overhead mínimo
```

Portanto, o tamanho máximo do plaintext para RSA-2048/PKCS1Padding é:

```
tamanho_máximo = (2048 / 8) − 11 = 256 − 11 = 245 bytes
```

#### 3. O arquivo PDF é muito maior que 245 bytes

O PDF desta lista de exercícios possui dezenas ou centenas de **kilobytes**.
Mesmo o menor PDF real supera facilmente 245 bytes.
O JCA detecta essa violação antes de qualquer operação e lança `IllegalBlockSizeException`.

```
PDF típico:  50 KB  = 51.200 bytes
Limite RSA:           245 bytes
Excesso:          ≈ 51.000 bytes  → ERRO
```

#### 4. Por que o RSA foi projetado assim?

O RSA é fundamentado na dificuldade de fatorar números primos grandes.
A operação matemática central é:

```
cifragem:   C = M^e  mod n
decifragem: M = C^d  mod n
```

Onde `M` (mensagem) **precisa ser um inteiro < n**. Não existe como estender
isso para dados arbitrariamente grandes sem quebrar a estrutura matemática.

#### 5. A solução correta: Criptografia Híbrida (Envelope Digital)

A solução padrão da indústria — e o que é pedido na Questão 3 — é a
**criptografia híbrida**:

```
┌──────────────────────────────────────────────────────────────┐
│  PROBLEMA: RSA não cifra arquivos grandes                     │
│                                                               │
│  SOLUÇÃO: Envelope Digital                                    │
│                                                               │
│  1. Gera chave AES-256 aleatória (32 bytes → cabe no RSA)    │
│  2. Cifra o arquivo (qualquer tamanho) com AES → veloz        │
│  3. Cifra a chave AES com RSA → "envelope digital"            │
│                                                               │
│  AES: cifrador simétrico de bloco, sem limite de tamanho     │
│  RSA: cifra apenas a pequena chave AES (32 bytes << 245 B)   │
└──────────────────────────────────────────────────────────────┘
```

| Propriedade        | RSA puro (inviável)    | Envelope Digital (correto) |
|--------------------|------------------------|---------------------------|
| Tamanho máximo     | 245 bytes              | Ilimitado (via AES)       |
| Velocidade         | Muito lento            | AES é ~1000× mais rápido  |
| Segurança          | Limitada ao tamanho    | Segurança híbrida total   |
| Padrão indústria   | ❌ Não aplicável        | ✅ TLS, PGP, S/MIME       |

---

### Resumo da Resposta

> O programa lança `javax.crypto.IllegalBlockSizeException` porque o RSA-2048
> com PKCS1Padding suporta no máximo **245 bytes** de plaintext por operação,
> e o arquivo PDF possui tamanho muito superior a esse limite.
> Isso decorre da própria estrutura matemática do RSA: a mensagem deve ser
> representável como um inteiro menor que o módulo `n` (256 bytes), com os
> bytes restantes reservados para o overhead do padding de segurança.
> A solução correta, implementada na Questão 3, é o **Envelope Digital**
> (criptografia híbrida AES + RSA).

---

*Gustavo H. Probst & Felipe Behling — FURB, Segurança da Informação, 2025*
