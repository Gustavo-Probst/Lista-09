import java.io.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import javax.crypto.*;

/**
 * ============================================================
 *  Exercicio1.java — Setup + Questão 1
 *  Disciplina: Segurança da Informação — FURB (Prof. Gilvan Justino)
 *  Participantes: Gustavo (eu) ↔ Felipe (colega)
 * ============================================================
 *
 *  FLUXO COMPLETO:
 *  1. Ambos geram seus pares de chaves RSA-2048 e salvam em arquivos.
 *  2. Compartilham as chaves PÚBLICAS entre si.
 *  3. Gustavo cifra uma mensagem (≤ 50 chars) com a chave pública de Felipe → salva .enc
 *  4. Felipe decifra o .enc com a sua própria chave privada.
 *
 *  CONVENÇÃO DE ARQUIVOS (diretório keys/):
 *    gustavo_public.key   — chave pública  de Gustavo  (formato X.509 DER)
 *    gustavo_private.key  — chave privada  de Gustavo  (formato PKCS#8 DER)
 *    felipe_public.key    — chave pública  de Felipe   (formato X.509 DER)
 *    felipe_private.key   — chave privada  de Felipe   (formato PKCS#8 DER)
 *
 *  DEPENDÊNCIAS: apenas java.security / javax.crypto / java.io (JDK padrão)
 * ============================================================
 */
public class Exercicio1 {

    // ── Constantes ──────────────────────────────────────────────────────────
    private static final String RSA_ALGORITHM  = "RSA";
    private static final String RSA_CIPHER     = "RSA/ECB/PKCS1Padding";
    private static final int    RSA_KEY_SIZE   = 2048;   // bits

    // ════════════════════════════════════════════════════════════════════════
    //  SETUP — Geração e Persistência dos Pares de Chaves RSA
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Gera um par de chaves RSA-2048 e salva cada chave em arquivo binário DER.
     *
     * @param nomeAluno      Prefixo dos arquivos (ex: "gustavo" ou "felipe")
     * @param diretorioSaida Pasta onde as chaves serão persistidas
     */
    public static void gerarEsalvarParDeChaves(String nomeAluno, String diretorioSaida) throws Exception {
        System.out.println("┌─ Gerando par de chaves RSA-" + RSA_KEY_SIZE + " para: " + nomeAluno.toUpperCase());

        // 1. Inicializa o gerador com entropia segura
        KeyPairGenerator kpg = KeyPairGenerator.getInstance(RSA_ALGORITHM);
        kpg.initialize(RSA_KEY_SIZE, new SecureRandom());

        // 2. Gera o par
        KeyPair par = kpg.generateKeyPair();

        // 3. Garante que o diretório existe
        new File(diretorioSaida).mkdirs();

        // 4. Salva a chave pública (X.509/SubjectPublicKeyInfo DER)
        String caminhoPublica = diretorioSaida + "/" + nomeAluno + "_public.key";
        salvarBytesEmArquivo(par.getPublic().getEncoded(), caminhoPublica);
        System.out.println("│  [✓] Chave pública  → " + caminhoPublica);

        // 5. Salva a chave privada (PKCS#8 DER)
        String caminhoPrivada = diretorioSaida + "/" + nomeAluno + "_private.key";
        salvarBytesEmArquivo(par.getPrivate().getEncoded(), caminhoPrivada);
        System.out.println("└  [✓] Chave privada  → " + caminhoPrivada);
    }

    /** Escreve um array de bytes em arquivo. */
    private static void salvarBytesEmArquivo(byte[] dados, String caminho) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(caminho)) {
            fos.write(dados);
        }
    }

    // ════════════════════════════════════════════════════════════════════════
    //  Utilitários — Carregamento de Chaves a partir de Arquivo
    // ════════════════════════════════════════════════════════════════════════

    /**
     * Carrega uma chave PÚBLICA RSA de um arquivo DER (X.509).
     * Ex: Gustavo carrega o arquivo "felipe_public.key" para cifrar.
     */
    public static PublicKey carregarChavePublica(String caminho) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(caminho));
        X509EncodedKeySpec spec = new X509EncodedKeySpec(bytes);
        return KeyFactory.getInstance(RSA_ALGORITHM).generatePublic(spec);
    }

    /**
     * Carrega uma chave PRIVADA RSA de um arquivo DER (PKCS#8).
     * Ex: Felipe carrega seu próprio "felipe_private.key" para decifrar.
     */
    public static PrivateKey carregarChavePrivada(String caminho) throws Exception {
        byte[] bytes = Files.readAllBytes(Paths.get(caminho));
        PKCS8EncodedKeySpec spec = new PKCS8EncodedKeySpec(bytes);
        return KeyFactory.getInstance(RSA_ALGORITHM).generatePrivate(spec);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  QUESTÃO 1 — Cifrar mensagem com chave pública do destinatário
    // ════════════════════════════════════════════════════════════════════════

    /**
     * [GUSTAVO] Cifra uma mensagem de texto (≤ 50 caracteres) com a chave
     * pública RSA de Felipe e salva o bloco cifrado em arquivo .enc.
     *
     * Limite técnico do RSA-2048/PKCS1:
     *   tamanho máximo do plaintext = (2048/8) - 11 = 245 bytes.
     *   Uma mensagem de 50 chars UTF-8 ≤ 200 bytes → sem problemas.
     *
     * @param mensagem           Texto a cifrar (≤ 50 chars)
     * @param chavePublicaFelipe Chave pública RSA de Felipe
     * @param arquivoSaida       Arquivo .enc de saída
     */
    public static void cifrarMensagem(String mensagem, PublicKey chavePublicaFelipe,
                                       String arquivoSaida) throws Exception {

        if (mensagem.length() > 50) {
            throw new IllegalArgumentException(
                "Mensagem excede 50 caracteres! Tamanho atual: " + mensagem.length());
        }

        System.out.println("\n┌─ [GUSTAVO] Cifrando mensagem para Felipe");
        System.out.println("│  Mensagem original : \"" + mensagem + "\"");
        System.out.println("│  Tamanho (chars)   : " + mensagem.length());

        // RSA em modo ENCRYPT com padding PKCS#1 v1.5
        Cipher cipher = Cipher.getInstance(RSA_CIPHER);
        cipher.init(Cipher.ENCRYPT_MODE, chavePublicaFelipe);

        // Cifra os bytes UTF-8 da mensagem
        byte[] msgBytes    = mensagem.getBytes("UTF-8");
        byte[] msgCifrada  = cipher.doFinal(msgBytes);

        // Persiste o bloco cifrado
        new File(arquivoSaida).getParentFile().mkdirs();
        salvarBytesEmArquivo(msgCifrada, arquivoSaida);

        System.out.println("│  Bloco cifrado     : " + msgCifrada.length + " bytes (= tamanho da chave RSA/8)");
        System.out.println("└  [✓] Arquivo gerado → " + arquivoSaida);
    }

    // ════════════════════════════════════════════════════════════════════════
    //  QUESTÃO 1 — Decifrar mensagem com chave privada do destinatário
    // ════════════════════════════════════════════════════════════════════════

    /**
     * [FELIPE] Lê o arquivo .enc enviado por Gustavo e decifra com a
     * chave privada RSA de Felipe, devolvendo o texto original.
     *
     * @param arquivoEntrada     Arquivo .enc recebido de Gustavo
     * @param chavePrivadaFelipe Chave privada RSA de Felipe
     * @return String com a mensagem decifrada
     */
    public static String decifrarMensagem(String arquivoEntrada, PrivateKey chavePrivadaFelipe)
            throws Exception {

        System.out.println("\n┌─ [FELIPE] Decifrando mensagem de Gustavo");
        System.out.println("│  Arquivo de entrada : " + arquivoEntrada);

        // Lê o bloco cifrado
        byte[] msgCifrada = Files.readAllBytes(Paths.get(arquivoEntrada));

        // RSA em modo DECRYPT com o mesmo padding usado na cifragem
        Cipher cipher = Cipher.getInstance(RSA_CIPHER);
        cipher.init(Cipher.DECRYPT_MODE, chavePrivadaFelipe);

        byte[] msgBytes        = cipher.doFinal(msgCifrada);
        String msgDecifrada    = new String(msgBytes, "UTF-8");

        System.out.println("│  Mensagem decifrada : \"" + msgDecifrada + "\"");
        System.out.println("└  [✓] Decifração concluída com sucesso!");

        return msgDecifrada;
    }

    // ════════════════════════════════════════════════════════════════════════
    //  MAIN — Orquestração do fluxo completo
    // ════════════════════════════════════════════════════════════════════════

    public static void main(String[] args) {

        // Diretórios e arquivos utilizados
        final String DIR_CHAVES      = "keys";
        final String DIR_OUTPUT      = "output";
        final String ARQ_MSG_CIFRADA = DIR_OUTPUT + "/mensagem_cifrada_gustavo_para_felipe.enc";

        // Mensagem que Gustavo enviará para Felipe (máx. 50 chars)
        final String MENSAGEM = "Ola Felipe! Segredo do Gustavo. #FURB";

        try {
            System.out.println("═══════════════════════════════════════════════");
            System.out.println("  SETUP — GERAÇÃO DE CHAVES RSA");
            System.out.println("═══════════════════════════════════════════════");

            // Passo 1: Cada aluno gera seu par de chaves RSA
            gerarEsalvarParDeChaves("gustavo", DIR_CHAVES);
            gerarEsalvarParDeChaves("felipe",  DIR_CHAVES);

            System.out.println("\n═══════════════════════════════════════════════");
            System.out.println("  QUESTÃO 1 — CIFRAGEM (GUSTAVO → FELIPE)");
            System.out.println("═══════════════════════════════════════════════");

            new File(DIR_OUTPUT).mkdirs();

            // Passo 2: Gustavo carrega a chave PÚBLICA de Felipe (compartilhada)
            PublicKey chavePublicaFelipe = carregarChavePublica(DIR_CHAVES + "/felipe_public.key");

            // Passo 3: Gustavo cifra a mensagem e salva o arquivo .enc
            cifrarMensagem(MENSAGEM, chavePublicaFelipe, ARQ_MSG_CIFRADA);

            System.out.println("\n═══════════════════════════════════════════════");
            System.out.println("  QUESTÃO 1 — DECIFRAGEM (FELIPE)");
            System.out.println("═══════════════════════════════════════════════");

            // Passo 4: Felipe carrega a SUA chave privada
            PrivateKey chavePrivadaFelipe = carregarChavePrivada(DIR_CHAVES + "/felipe_private.key");

            // Passo 5: Felipe decifra a mensagem recebida
            String msgRecebida = decifrarMensagem(ARQ_MSG_CIFRADA, chavePrivadaFelipe);

            System.out.println("\n═══════════════════════════════════════════════");
            System.out.println("  RESULTADO FINAL");
            System.out.println("═══════════════════════════════════════════════");
            System.out.println("  Mensagem enviada  : \"" + MENSAGEM    + "\"");
            System.out.println("  Mensagem recebida : \"" + msgRecebida + "\"");
            System.out.println("  Íntegra (match)   : " + MENSAGEM.equals(msgRecebida));

        } catch (IllegalArgumentException e) {
            System.err.println("[ERRO DE VALIDAÇÃO] " + e.getMessage());
        } catch (Exception e) {
            System.err.println("[ERRO INESPERADO] " + e.getMessage());
        }
    }
}
