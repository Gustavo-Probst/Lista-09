import java.security.*;
import java.security.spec.*;
import javax.crypto.*;
import javax.crypto.spec.*;
import java.io.*;
import java.nio.file.*;
import java.util.Arrays;

/**
 * ============================================================
 *  Exercicio2.java — Questão 3: Envelope Digital
 *  Disciplina: Segurança da Informação — FURB (Prof. Gilvan Justino)
 *  Participantes: Gustavo (remetente) ↔ Felipe (destinatário)
 * ============================================================
 *
 *  MOTIVAÇÃO (por que não cifrar a imagem direto com RSA?):
 *  → RSA-2048 suporta no máximo ~245 bytes por vez.
 *  → Imagens têm kilobytes ou megabytes → inviável cifrar diretamente.
 *  → Solução: Criptografia Híbrida (Envelope Digital)
 *
 *  FLUXO DO ENVELOPE DIGITAL:
 *  ┌─ GUSTAVO (remetente) ─────────────────────────────────────┐
 *  │  1. Gera chave AES-256 aleatória (chave de sessão)         │
 *  │  2. Cifra a imagem com AES-256-CBC → imagem_cifrada.aes    │
 *  │  3. Cifra a chave AES com RSA pub(Felipe) → envelope.env   │
 *  │  4. Envia AMBOS os arquivos para Felipe                     │
 *  └────────────────────────────────────────────────────────────┘
 *  ┌─ FELIPE (destinatário) ───────────────────────────────────┐
 *  │  5. Decifra o envelope com sua chave RSA privada → chaveAES│
 *  │  6. Usa a chaveAES para decifrar a imagem → imagem.png     │
 *  └────────────────────────────────────────────────────────────┘
 *
 *  PRÉ-REQUISITO: Execute Exercicio1 primeiro para gerar as chaves RSA.
 *
 *  CONVENÇÃO DE ARQUIVOS:
 *    input/imagem_gustavo.png      → imagem original de Gustavo
 *    output/imagem_cifrada.aes     → imagem cifrada com AES [IV(16B) + dados]
 *    output/envelope_digital.env   → chave AES cifrada com RSA(pub Felipe)
 *    output/imagem_decifrada.png   → imagem recuperada por Felipe
 * ============================================================
 */
public class Exercicio2 {

    // ── Constantes ──────────────────────────────────────────────────────────
    private static final String RSA_ALGORITHM = "RSA";
    private static final String RSA_CIPHER    = "RSA/ECB/PKCS1Padding";
    private static final String AES_ALGORITHM = "AES";
    private static final String AES_CIPHER    = "AES/CBC/PKCS5Padding";
    private static final int    AES_KEY_BITS  = 256;   // tamanho da chave AES
    private static final int    AES_IV_BYTES  = 16;    // tamanho do IV (bloco AES = 128 bits)

    // ════════════════════════════════════════════════════════════════════════
    //  Utilitários — Carregamento de Chaves RSA
    // ════════════════════════════════════════════════════════════════════════

    /** Carrega chave PÚBLICA RSA de arquivo DER (X.509). */
    public static PublicKey carregarChavePublica(String caminho) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(caminho));
        return KeyFactory.getInstance(RSA_ALGORITHM)
                         .generatePublic(new X509EncodedKeySpec(bytes));
    }

    /** Carrega chave PRIVADA RSA de arquivo DER (PKCS#8). */
    public static PrivateKey carregarChavePrivada(String caminho) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(caminho));
        return KeyFactory.getInstance(RSA_ALGORITHM)
                         .generatePrivate(new PKCS8EncodedKeySpec(bytes));
    }

    // ════════════════════════════════════════════════════════════════════════
    //  LADO DO GUSTAVO — Passo 1: Gerar Chave de Sessão AES-256
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Gera uma chave de sessão AES-256 aleatória usando SecureRandom.
     * Essa chave é efêmera: usada uma única vez, descartada após o envelope.
     *
     * @return SecretKey AES-256 recém-gerada
     */
    public static SecretKey gerarChaveAES() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance(AES_ALGORITHM);
        kg.init(AES_KEY_BITS, new SecureRandom());
        SecretKey chave = kg.generateKey();
        System.out.println("  [✓] Chave AES-" + AES_KEY_BITS + " de sessão gerada ("
                           + chave.getEncoded().length + " bytes)");
        return chave;
    }

    // ════════════════════════════════════════════════════════════════════════
    //  LADO DO GUSTAVO — Passo 2: Cifrar Imagem com AES-256-CBC
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Cifra um arquivo de imagem usando AES-256-CBC com IV aleatório.
     *
     * Estrutura do arquivo de saída (.aes):
     *   [ IV (16 bytes) ][ dados cifrados (N bytes) ]
     *
     * O IV é público e pode ser transmitido junto com os dados — ele apenas
     * garante que cifrar a mesma imagem duas vezes produza resultados diferentes.
     *
     * @param caminhoImagem Imagem original de entrada
     * @param caminhoSaida  Arquivo cifrado de saída (.aes)
     * @param chaveAES      Chave de sessão AES
     */
    public static void cifrarImagemComAES(String caminhoImagem, String caminhoSaida,
                                           SecretKey chaveAES) throws Exception {

        System.out.println("\n┌─ [GUSTAVO] Cifrando imagem com AES-256-CBC");
        System.out.println("│  Entrada : " + caminhoImagem);

        // 1. Gera um IV aleatório (não reutilizar IVs com a mesma chave!)
        byte[] iv = new byte[AES_IV_BYTES];
        new SecureRandom().nextBytes(iv);
        IvParameterSpec ivSpec = new IvParameterSpec(iv);

        // 2. Inicializa o Cipher AES-CBC em modo de cifragem
        Cipher cipher = Cipher.getInstance(AES_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, chaveAES, ivSpec);

        // 3. Lê todos os bytes da imagem
        byte[] imagemBytes   = Files.readAllBytes(Paths.get(caminhoImagem));
        byte[] dadosCifrados = cipher.doFinal(imagemBytes);

        // 4. Salva: IV (16 B) + dados cifrados — formato simples de leitura sequencial
        new File(caminhoSaida).getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(caminhoSaida)) {
            fos.write(iv);           // prefixo fixo: 16 bytes do IV
            fos.write(dadosCifrados);
        }

        System.out.println("│  Tamanho original : " + imagemBytes.length + " bytes");
        System.out.println("│  Tamanho cifrado  : " + (AES_IV_BYTES + dadosCifrados.length)
                           + " bytes (IV + dados)");
        System.out.println("└  [✓] Arquivo cifrado → " + caminhoSaida);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  LADO DO GUSTAVO — Passo 3: Criar o Envelope Digital
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Cria o envelope digital: cifra a chave AES com a chave PÚBLICA RSA de Felipe.
     *
     * Somente Felipe (detentor da chave privada correspondente) conseguirá
     * decifrar este envelope e recuperar a chave AES.
     *
     * Por que isso funciona?
     *   A chave AES tem apenas 32 bytes → cabe confortavelmente no bloco
     *   RSA-2048 (limite: 245 bytes com PKCS1Padding).
     *
     * @param chaveAES           Chave de sessão a proteger
     * @param chavePublicaFelipe Chave pública RSA de Felipe
     * @param caminhoEnvelope    Arquivo de saída do envelope (.env)
     */
    public static void criarEnvelopeDigital(SecretKey chaveAES, PublicKey chavePublicaFelipe,
                                             String caminhoEnvelope) throws Exception {

        System.out.println("\n┌─ [GUSTAVO] Criando envelope digital");

        // Cifra os 32 bytes da chave AES com RSA público de Felipe
        Cipher cipher = Cipher.getInstance(RSA_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, chavePublicaFelipe);

        byte[] chaveAESBytes  = chaveAES.getEncoded();       // 32 bytes (AES-256)
        byte[] envelopeBytes  = cipher.doFinal(chaveAESBytes);

        new File(caminhoEnvelope).getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(caminhoEnvelope)) {
            fos.write(envelopeBytes);
        }

        System.out.println("│  Chave AES original : " + chaveAESBytes.length + " bytes");
        System.out.println("│  Envelope cifrado   : " + envelopeBytes.length
                           + " bytes (bloco RSA-2048)");
        System.out.println("└  [✓] Envelope digital → " + caminhoEnvelope);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  LADO DO FELIPE — Passo 5: Abrir o Envelope Digital
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Felipe abre o envelope digital decifrando-o com a SUA chave PRIVADA RSA.
     * Resultado: a chave AES de sessão original de Gustavo é recuperada.
     *
     * @param caminhoEnvelope    Arquivo .env recebido de Gustavo
     * @param chavePrivadaFelipe Chave privada RSA de Felipe
     * @return SecretKey AES recuperada
     */
    public static SecretKey abrirEnvelopeDigital(String caminhoEnvelope,
                                                  PrivateKey chavePrivadaFelipe) throws Exception {

        System.out.println("\n┌─ [FELIPE] Abrindo envelope digital");

        byte[] envelopeBytes = Files.readAllBytes(Paths.get(caminhoEnvelope));

        Cipher cipher = Cipher.getInstance(RSA_CIPHER);
        cipher.init(Cipher.DECRYPT_MODE, chavePrivadaFelipe);

        byte[] chaveAESBytes  = cipher.doFinal(envelopeBytes);

        // Reconstrói o objeto SecretKey a partir dos bytes brutos
        SecretKey chaveAES = new SecretKeySpec(chaveAESBytes, AES_ALGORITHM);

        System.out.println("│  Envelope decifrado : " + chaveAESBytes.length
                           + " bytes → chave AES-" + (chaveAESBytes.length * 8) + " recuperada");
        System.out.println("└  [✓] Chave AES extraída com sucesso!");

        return chaveAES;
    }

    // ════════════════════════════════════════════════════════════════════════
    //  LADO DO FELIPE — Passo 6: Decifrar a Imagem com a Chave AES
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Felipe decifra a imagem usando a chave AES recuperada do envelope.
     *
     * Leitura do arquivo .aes:
     *   Primeiros 16 bytes → IV
     *   Restante            → dados cifrados
     *
     * @param caminhoArquivoCifrado Arquivo .aes recebido de Gustavo
     * @param caminhoSaida          Imagem decifrada de saída
     * @param chaveAES              Chave AES recuperada do envelope
     */
    public static void decifrarImagemComAES(String caminhoArquivoCifrado, String caminhoSaida,
                                             SecretKey chaveAES) throws Exception {

        System.out.println("\n┌─ [FELIPE] Decifrando imagem com chave AES recuperada");

        // 1. Lê o arquivo completo (IV + dados cifrados)
        byte[] arquivoCompleto = Files.readAllBytes(Paths.get(caminhoArquivoCifrado));

        // 2. Extrai os primeiros 16 bytes → IV
        byte[] iv = Arrays.copyOfRange(arquivoCompleto, 0, AES_IV_BYTES);

        // 3. Extrai o restante → dados cifrados
        byte[] dadosCifrados = Arrays.copyOfRange(arquivoCompleto, AES_IV_BYTES, arquivoCompleto.length);

        // 4. Decifra com o mesmo modo (AES-CBC) e IV extraído
        Cipher cipher = Cipher.getInstance(AES_CIPHER);
        cipher.init(Cipher.DECRYPT_MODE, chaveAES, new IvParameterSpec(iv));

        byte[] imagemBytes = cipher.doFinal(dadosCifrados);

        // 5. Persiste a imagem recuperada
        new File(caminhoSaida).getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(caminhoSaida)) {
            fos.write(imagemBytes);
        }

        System.out.println("│  Tamanho recuperado : " + imagemBytes.length + " bytes");
        System.out.println("└  [✓] Imagem decifrada → " + caminhoSaida);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  MAIN — Orquestração do Envelope Digital completo
    // ════════════════════════════════════════════════════════════════════════

    public static void main(String[] args) {

        final String DIR_CHAVES      = "keys";
        final String IMAGEM_ORIGINAL = "input/imagem_gustavo.png";
        final String IMAGEM_CIFRADA  = "output/imagem_cifrada.aes";
        final String ENVELOPE        = "output/envelope_digital.env";
        final String IMAGEM_DECIF    = "output/imagem_decifrada.png";

        try {
            // Garante que os diretórios existem
            new File("output").mkdirs();
            new File("input").mkdirs();

            // Cria um arquivo de imagem simulado caso não exista
            // (em produção: coloque um PNG/JPG real em input/)
            if (!new File(IMAGEM_ORIGINAL).exists()) {
                try (FileOutputStream fos = new FileOutputStream(IMAGEM_ORIGINAL)) {
                    // Simula ~500 bytes de dados binários de imagem
                    byte[] dadosSimulados = new byte[512];
                    new SecureRandom().nextBytes(dadosSimulados);
                    fos.write(dadosSimulados);
                }
                System.out.println("[INFO] Imagem simulada criada em: " + IMAGEM_ORIGINAL
                                 + " — substitua por um PNG/JPG real para o AVA.\n");
            }

            System.out.println("═══════════════════════════════════════════════");
            System.out.println("  QUESTÃO 3 — ENVELOPE DIGITAL");
            System.out.println("═══════════════════════════════════════════════");

            // ── LADO DO GUSTAVO ─────────────────────────────────────────────
            System.out.println("\n── GUSTAVO: Preparando envio ──────────────────");

            // Carrega a chave pública de Felipe (ele compartilhou previamente)
            PublicKey chavePublicaFelipe = carregarChavePublica(DIR_CHAVES + "/felipe_public.key");

            // Passo 1: Gera a chave AES de sessão
            System.out.println("Passo 1 — Gerar chave AES de sessão:");
            SecretKey chaveAES = gerarChaveAES();

            // Passo 2: Cifra a imagem com AES
            System.out.println("\nPasso 2 — Cifrar imagem com AES:");
            cifrarImagemComAES(IMAGEM_ORIGINAL, IMAGEM_CIFRADA, chaveAES);

            // Passo 3: Cria o envelope digital (chave AES cifrada com RSA pub de Felipe)
            System.out.println("\nPasso 3 — Criar envelope digital:");
            criarEnvelopeDigital(chaveAES, chavePublicaFelipe, ENVELOPE);

            System.out.println("\n  [→] Gustavo envia para Felipe:");
            System.out.println("       " + IMAGEM_CIFRADA + "  (imagem AES)");
            System.out.println("       " + ENVELOPE       + "  (envelope digital)");

            // ── LADO DO FELIPE ──────────────────────────────────────────────
            System.out.println("\n── FELIPE: Recebendo e decifrando ─────────────");

            // Carrega a chave privada de Felipe
            PrivateKey chavePrivadaFelipe = carregarChavePrivada(DIR_CHAVES + "/felipe_private.key");

            // Passo 5: Abre o envelope → recupera a chave AES
            System.out.println("\nPasso 5 — Abrir envelope digital:");
            SecretKey chaveAESRecuperada = abrirEnvelopeDigital(ENVELOPE, chavePrivadaFelipe);

            // Passo 6: Decifra a imagem com a chave AES recuperada
            System.out.println("\nPasso 6 — Decifrar imagem:");
            decifrarImagemComAES(IMAGEM_CIFRADA, IMAGEM_DECIF, chaveAESRecuperada);

            // ── VERIFICAÇÃO DE INTEGRIDADE ───────────────────────────────────
            System.out.println("\n═══════════════════════════════════════════════");
            System.out.println("  VERIFICAÇÃO DE INTEGRIDADE");
            System.out.println("═══════════════════════════════════════════════");

            byte[] original  = Files.readAllBytes(Paths.get(IMAGEM_ORIGINAL));
            byte[] decifrada = Files.readAllBytes(Paths.get(IMAGEM_DECIF));
            boolean identicos = Arrays.equals(original, decifrada);

            System.out.println("  Original  == Decifrada : " + identicos);
            if (identicos) {
                System.out.println("  [✓] Imagem recuperada com perfeição — Envelope Digital funcionou!");
            } else {
                System.out.println("  [✗] ERRO: arquivos divergem. Verifique as chaves.");
            }

        } catch (Exception e) {
            System.err.println("[ERRO] " + e.getMessage());
            e.printStackTrace();
        }
    }
}
