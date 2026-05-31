import java.security.*;
import java.security.spec.*;
import java.io.*;
import java.nio.file.*;

/**
 * ============================================================
 *  Exercicio3.java — Questão 4: Assinatura Digital
 *  Disciplina: Segurança da Informação — FURB (Prof. Gilvan Justino)
 *  Participantes: Gustavo (assina) ↔ Felipe (verifica)
 * ============================================================
 *
 *  O QUE É UMA ASSINATURA DIGITAL?
 *  Uma assinatura digital garante:
 *   ✔ AUTENTICIDADE  — o arquivo veio de Gustavo (dono da chave privada)
 *   ✔ INTEGRIDADE    — o conteúdo não foi alterado desde a assinatura
 *   ✔ NÃO-REPÚDIO   — Gustavo não pode negar ter assinado
 *
 *  ALGORITMO: SHA256withRSA
 *   1. Calcula o hash SHA-256 do conteúdo do arquivo (32 bytes fixos)
 *   2. Cifra o hash com a chave PRIVADA de Gustavo → assinatura digital
 *
 *  VERIFICAÇÃO (por Felipe):
 *   1. Decifra a assinatura com a chave PÚBLICA de Gustavo → hash original
 *   2. Recalcula o hash SHA-256 do arquivo recebido
 *   3. Compara: se iguais → arquivo autêntico e íntegro
 *
 *  FLUXO:
 *  ┌─ GUSTAVO (assina) ─────────────────────────────────────────┐
 *  │  1. Usa chave_privada_gustavo.key para assinar o arquivo    │
 *  │  2. Gera documento_gustavo.sig                              │
 *  │  3. Envia: arquivo original + .sig para Felipe              │
 *  └─────────────────────────────────────────────────────────────┘
 *  ┌─ FELIPE (verifica) ────────────────────────────────────────┐
 *  │  4. Carrega arquivo + .sig + chave_publica_gustavo.key      │
 *  │  5. Verifica → válido ou inválido                           │
 *  └─────────────────────────────────────────────────────────────┘
 *
 *  PRÉ-REQUISITO: Execute Exercicio1 primeiro para gerar as chaves RSA.
 *
 *  CONVENÇÃO DE ARQUIVOS:
 *    input/documento_gustavo.txt       → arquivo que Gustavo vai assinar
 *    output/documento_gustavo.sig      → assinatura digital (bytes RSA)
 *    output/documento_adulterado.txt   → cópia adulterada (para demonstrar falha)
 * ============================================================
 */
public class Exercicio3 {

    // ── Constantes ──────────────────────────────────────────────────────────
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final String RSA_ALGORITHM       = "RSA";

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
    //  LADO DO GUSTAVO — Assinar arquivo digitalmente
    // ════════════════════════════════════════════════════════════════════════

    /**
     * [GUSTAVO] Assina digitalmente um arquivo usando SHA256withRSA.
     *
     * Internamente, o JCA:
     *   (a) Alimenta todos os bytes do arquivo ao motor SHA-256
     *   (b) Obtém o digest de 32 bytes
     *   (c) Cifra o digest com a chave privada RSA de Gustavo (operação RSA)
     *   (d) O resultado (256 bytes para RSA-2048) é a assinatura digital
     *
     * @param caminhoArquivo      Arquivo qualquer a ser assinado
     * @param caminhoAssinatura   Arquivo .sig onde a assinatura será salva
     * @param chavePrivadaGustavo Chave privada RSA de Gustavo
     */
    public static void assinarArquivo(String caminhoArquivo, String caminhoAssinatura,
                                       PrivateKey chavePrivadaGustavo) throws Exception {

        System.out.println("┌─ [GUSTAVO] Assinando arquivo digitalmente");
        System.out.println("│  Arquivo        : " + caminhoArquivo);
        System.out.println("│  Algoritmo      : " + SIGNATURE_ALGORITHM);

        // 1. Obtém a instância do motor de assinatura
        Signature assinador = Signature.getInstance(SIGNATURE_ALGORITHM);

        // 2. Inicializa para assinar com a chave privada de Gustavo
        assinador.initSign(chavePrivadaGustavo, new SecureRandom());

        // 3. Alimenta os bytes do arquivo ao motor (calcula SHA-256 internamente)
        byte[] arquivoBytes = Files.readAllBytes(Paths.get(caminhoArquivo));
        assinador.update(arquivoBytes);

        // 4. Finaliza e obtém a assinatura digital (32 bytes de hash cifrado com RSA)
        byte[] assinatura = assinador.sign();

        // 5. Salva a assinatura em arquivo .sig
        new File(caminhoAssinatura).getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(caminhoAssinatura)) {
            fos.write(assinatura);
        }

        System.out.println("│  Tamanho arquivo  : " + arquivoBytes.length + " bytes");
        System.out.println("│  Tamanho assinatura: " + assinatura.length
                           + " bytes (= tamanho do bloco RSA-2048)");
        System.out.println("└  [✓] Assinatura salva → " + caminhoAssinatura);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  LADO DO FELIPE — Verificar assinatura digital
    // ════════════════════════════════════════════════════════════════════════

    /**
     * [FELIPE] Verifica se o arquivo recebido de Gustavo é autêntico e íntegro.
     *
     * Internamente, o JCA:
     *   (a) Decifra a assinatura com a chave PÚBLICA de Gustavo → hash original
     *   (b) Recalcula o SHA-256 do arquivo recebido → hash atual
     *   (c) Compara os dois hashes:
     *       ✓ iguais   → arquivo genuíno, assinado por Gustavo, sem alterações
     *       ✗ diferentes → arquivo adulterado ou assinatura inválida
     *
     * @param caminhoArquivo      Arquivo recebido de Gustavo
     * @param caminhoAssinatura   Arquivo .sig recebido de Gustavo
     * @param chavePublicaGustavo Chave pública RSA de Gustavo (compartilhada)
     * @return true se a assinatura for válida; false caso contrário
     */
    public static boolean verificarAssinatura(String caminhoArquivo, String caminhoAssinatura,
                                               PublicKey chavePublicaGustavo) throws Exception {

        System.out.println("┌─ [FELIPE] Verificando assinatura de Gustavo");
        System.out.println("│  Arquivo     : " + caminhoArquivo);
        System.out.println("│  Assinatura  : " + caminhoAssinatura);

        // 1. Obtém o motor de verificação
        Signature verificador = Signature.getInstance(SIGNATURE_ALGORITHM);

        // 2. Inicializa para verificar com a chave PÚBLICA de Gustavo
        verificador.initVerify(chavePublicaGustavo);

        // 3. Alimenta os bytes do arquivo recebido (recalcula SHA-256)
        byte[] arquivoBytes = Files.readAllBytes(Paths.get(caminhoArquivo));
        verificador.update(arquivoBytes);

        // 4. Carrega a assinatura recebida
        byte[] assinatura = Files.readAllBytes(Paths.get(caminhoAssinatura));

        // 5. Compara os hashes internamente e devolve o resultado
        boolean valida = verificador.verify(assinatura);

        if (valida) {
            System.out.println("│  Resultado   : ASSINATURA VÁLIDA ✓");
            System.out.println("└  [✓] Arquivo autêntico — veio de Gustavo e não foi alterado!");
        } else {
            System.out.println("│  Resultado   : ASSINATURA INVÁLIDA ✗");
            System.out.println("└  [✗] Arquivo ADULTERADO ou assinatura não corresponde!");
        }

        return valida;
    }

    // ════════════════════════════════════════════════════════════════════════
    //  Utilidade — Simular adulteração de arquivo (para demonstração)
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Cria uma cópia do arquivo original com o primeiro byte invertido bit-a-bit.
     * Essa mínima alteração já é suficiente para invalidar a assinatura, pois o
     * SHA-256 é extremamente sensível: qualquer mudança gera um hash completamente
     * diferente (efeito avalanche).
     *
     * @param caminhoOriginal  Arquivo original
     * @param caminhoAdulterado Destino da cópia adulterada
     */
    public static void simularAdulteracao(String caminhoOriginal, String caminhoAdulterado)
            throws Exception {

        byte[] bytes = Files.readAllBytes(Paths.get(caminhoOriginal));

        // Inverte todos os bits do primeiro byte (ex: 0x41 'A' → 0xBE)
        bytes[0] = (byte) (bytes[0] ^ 0xFF);

        new File(caminhoAdulterado).getParentFile().mkdirs();
        try (FileOutputStream fos = new FileOutputStream(caminhoAdulterado)) {
            fos.write(bytes);
        }

        System.out.println("\n  [SIMULAÇÃO] Arquivo adulterado (1 byte alterado) → " + caminhoAdulterado);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  MAIN — Orquestração completa da assinatura digital
    // ════════════════════════════════════════════════════════════════════════

    public static void main(String[] args) {

        final String DIR_CHAVES        = "keys";
        final String ARQ_PARA_ASSINAR  = "input/documento_gustavo.txt";
        final String ARQ_ASSINATURA    = "output/documento_gustavo.sig";
        final String ARQ_ADULTERADO    = "output/documento_adulterado.txt";

        try {
            new File("output").mkdirs();
            new File("input").mkdirs();

            // Cria um arquivo de texto de demonstração caso não exista
            if (!new File(ARQ_PARA_ASSINAR).exists()) {
                try (FileOutputStream fos = new FileOutputStream(ARQ_PARA_ASSINAR)) {
                    String conteudo =
                        "Declaração de Gustavo\n" +
                        "=====================\n" +
                        "Eu, Gustavo, declaro que este documento é verdadeiro e autêntico.\n" +
                        "Este arquivo foi assinado digitalmente com minha chave RSA privada.\n" +
                        "Qualquer alteração neste texto invalidará a assinatura.\n" +
                        "\nData: 2025 — FURB — Segurança da Informação\n";
                    fos.write(conteudo.getBytes("UTF-8"));
                }
                System.out.println("[INFO] Arquivo de demonstração criado em: " + ARQ_PARA_ASSINAR + "\n");
            }

            System.out.println("═══════════════════════════════════════════════");
            System.out.println("  QUESTÃO 4 — ASSINATURA DIGITAL");
            System.out.println("═══════════════════════════════════════════════");

            // ── LADO DO GUSTAVO ─────────────────────────────────────────────
            System.out.println("\n── GUSTAVO: Assinando o arquivo ───────────────");

            // Carrega a chave PRIVADA de Gustavo
            PrivateKey chavePrivadaGustavo = carregarChavePrivada(DIR_CHAVES + "/gustavo_private.key");

            // Assina o arquivo e salva a assinatura
            assinarArquivo(ARQ_PARA_ASSINAR, ARQ_ASSINATURA, chavePrivadaGustavo);

            System.out.println("\n  [→] Gustavo envia para Felipe:");
            System.out.println("       " + ARQ_PARA_ASSINAR + "  (documento)");
            System.out.println("       " + ARQ_ASSINATURA   + "  (assinatura .sig)");

            // ── LADO DO FELIPE ──────────────────────────────────────────────
            // Carrega a chave PÚBLICA de Gustavo (compartilhada na etapa de setup)
            PublicKey chavePublicaGustavo = carregarChavePublica(DIR_CHAVES + "/gustavo_public.key");

            // ── Cenário 1: Arquivo ORIGINAL ─────────────────────────────────
            System.out.println("\n── FELIPE: Verificação — Arquivo ORIGINAL ─────");
            boolean v1 = verificarAssinatura(ARQ_PARA_ASSINAR, ARQ_ASSINATURA, chavePublicaGustavo);

            // ── Cenário 2: Arquivo ADULTERADO (demonstração de falha) ────────
            System.out.println("\n── FELIPE: Verificação — Arquivo ADULTERADO ───");
            simularAdulteracao(ARQ_PARA_ASSINAR, ARQ_ADULTERADO);
            boolean v2 = verificarAssinatura(ARQ_ADULTERADO, ARQ_ASSINATURA, chavePublicaGustavo);

            // ── Resumo ───────────────────────────────────────────────────────
            System.out.println("\n═══════════════════════════════════════════════");
            System.out.println("  RESULTADO FINAL");
            System.out.println("═══════════════════════════════════════════════");
            System.out.printf("  Arquivo original  → Assinatura válida: %b%n", v1);
            System.out.printf("  Arquivo adulterado → Assinatura válida: %b%n", v2);
            System.out.println("\n  Conclusão: O efeito avalanche do SHA-256 garante que");
            System.out.println("  qualquer alteração (mesmo 1 bit) invalida a assinatura.");

        } catch (Exception e) {
            System.err.println("[ERRO] " + e.getMessage());
            e.printStackTrace();
        }
    }
}
