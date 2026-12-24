package com.joao.cyberaudit.service;

import com.joao.cyberaudit.model.*;
import org.apache.pdfbox.pdmodel.*;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.*;
import org.apache.pdfbox.pdmodel.graphics.color.*;
import org.apache.pdfbox.pdmodel.graphics.image.PDImageXObject;
import org.springframework.stereotype.Service;

import java.io.*;
import java.time.ZoneId;
import java.util.*;
import java.util.Base64;
import java.util.stream.Collectors;

/**
 * DOCUMENTO EM INGLÊS, POR DECISÃO — não passa pelo MessageCatalog.
 *
 * A interface é bilíngue (ver LocaleConfig); os relatórios exportáveis, não. É o
 * arquivo que o cliente encaminha para auditor, área de compliance ou cliente
 * dele, e inglês é a língua franca de laudo técnico de segurança. Um PDF que muda
 * de idioma conforme quem clicou "exportar" atrapalha justamente esse uso.
 *
 * Consequência conhecida: o TEXTO DOS ACHADOS dentro do documento vem do
 * ScanResult, que é montado no idioma da requisição. Um cliente navegando em
 * português exporta PDF com moldura em inglês e achados em português — como
 * sempre foi. Deixar tudo em inglês exigiria o resultado guardar ID + parâmetros
 * em vez de texto pronto, que é mudança de contrato registrada no PLANO_EXECUCAO.
 *
 * Ao adicionar texto aqui: escreva em inglês.
 */
@Service
public class PdfReportService {

    // ── Layout constants ──────────────────────────────────────────────────────
    private static final float M  = 45f;
    private static final float LH = 13f;
    private static final float PH = PDRectangle.A4.getHeight();   // 841.89
    private static final float PW = PDRectangle.A4.getWidth();    // 595.28
    private static final float CW = PW - 2 * M;                   // ~505

    // ── Grade horizontal ──────────────────────────────────────────────────────
    // Antes cada seção escolhia seu próprio recuo: título de seção em M+10, caixa
    // de resumo em M+12, linhas em M+8, alinhamentos à direita em PW-M-8, -12 e
    // PW-M. Cinco réguas diferentes na mesma página — é o que dava a impressão de
    // conteúdo solto. Passam a existir duas: a MOLDURA (M .. PW-M), que é a borda
    // das caixas e do rodapé, e o CONTEÚDO (LX .. RX), que é tudo que vive dentro
    // de uma caixa.
    private static final float PAD = 8f;               // respiro interno das caixas
    private static final float LX  = M + PAD;          // 53  — coluna de conteúdo
    private static final float RX  = PW - M - PAD;     // 542 — limite direito do conteúdo
    private static final float LX2 = LX + 6;           // 59  — indentação de 2º nível
    private static final float VX  = M + 155;          // 200 — coluna dos valores
    private static final float CIW = RX - LX;          // largura útil dentro da caixa
    private static final float VW  = RX - VX;          // largura de quebra dos valores

    /** Palavra sem espaço maior que isto é cortada: uma URL de 6 mil letras tomaria páginas. */
    private static final int MAX_PALAVRA = 600;

    // ── Color palette (R G B, range 0-1) ─────────────────────────────────────
    private static final float[] NAVY    = {0.05f, 0.08f, 0.12f};
    private static final float[] DARK    = {0.09f, 0.13f, 0.19f};
    private static final float[] ACCENT  = {0f,    0.83f, 0.63f};
    private static final float[] WHITE   = {1f,    1f,    1f};
    private static final float[] TEXT    = {0.12f, 0.16f, 0.22f};
    private static final float[] MUTED   = {0.42f, 0.50f, 0.58f};
    private static final float[] BORDER  = {0.86f, 0.89f, 0.92f};
    private static final float[] BGLIGHT = {0.96f, 0.97f, 0.98f};
    private static final float[] CRIT    = {0.84f, 0.10f, 0.10f};
    private static final float[] HIGH    = {0.89f, 0.40f, 0.05f};
    private static final float[] MED     = {0.76f, 0.52f, 0.04f};
    private static final float[] LOW_C   = {0.18f, 0.44f, 0.76f};
    private static final float[] INFO_C  = {0.44f, 0.53f, 0.62f};
    private static final float[] OK      = {0.05f, 0.60f, 0.36f};

    // ── Per-call state (protegido pelo synchronized do generatePdf) ───────────
    private PDDocument doc;
    private PDPageContentStream cs;
    private float cy;
    private int   pageNo;
    private String tituloPendente;   // título de seção à espera do primeiro item
    private PDType1Font bold, normal, mono;

    // Branding per-call (reset a cada generatePdf)
    private float[]  brandAccent;   // cor de destaque (padrão = ACCENT)
    private String   brandName;     // nome no header (padrão = "CYBERAUDIT")
    private byte[]   brandLogoBytes;// logo decodificado (null = sem logo)
    private ZoneId   zona = UserTimeZoneService.PADRAO; // fuso do carimbo "Generated"

    // ── Entry point ───────────────────────────────────────────────────────────

    /** Gera PDF sem branding (scan de convidado ou usuário sem conta EMPRESA). */
    public byte[] generatePdf(ScanResult r, String ignored) {
        return generatePdf(r, ignored, null, UserTimeZoneService.PADRAO);
    }

    /** Gera PDF com branding da conta Empresa, se configurado. */
    public byte[] generatePdf(ScanResult r, String ignored, Account account) {
        return generatePdf(r, ignored, account, UserTimeZoneService.PADRAO);
    }

    /**
     * Um PDF por vez (BUG-36, cyberaudit-qa): o documento e a marca ficam em campos desta
     * classe, que é uma só para todos os clientes. Sem a trava, dois pedidos juntos davam erro
     * ou misturavam os dados de um no laudo do outro. Gerar leva milissegundos.
     *
     * @param zona fuso de quem pediu o PDF — o carimbo "Generated" sai nele.
     */
    public synchronized byte[] generatePdf(ScanResult r, String ignored, Account account, ZoneId zona) {
        this.zona = zona;
        try {
            // ── Inicializa branding ──────────────────────────────────────────
            brandAccent    = ACCENT;
            brandName      = "CYBERAUDIT";
            brandLogoBytes = null;

            // A marca é de conta Empresa. Conta individual pode ter uma gravada de antes
            // do BUG-29, e ela não vale mais: sai o cabeçalho padrão.
            if (account != null && account.getType() == AccountType.COMPANY) {
                if (account.getBrandColor() != null)
                    brandAccent = hexToRgb(account.getBrandColor());
                if (account.getBrandReportName() != null
                        && !account.getBrandReportName().isBlank())
                    brandName = account.getBrandReportName().toUpperCase();
                // Revalida no render, não só na gravação: contas que já tinham logo
                // salvo antes da validação passariam direto para o PDFBox, e um logo
                // malformado/gigante derrubaria toda exportação de PDF da conta.
                var logo = BrandLogoValidator.validate(account.getBrandLogoBase64());
                brandLogoBytes = logo.valid() ? logo.bytes() : null;
            }

            doc    = new PDDocument();
            bold   = PDType1Font.HELVETICA_BOLD;
            normal = PDType1Font.HELVETICA;
            mono   = PDType1Font.COURIER;
            pageNo = 0;
            tituloPendente = null;
            cs     = null;

            openPage();
            coverHeader(r);
            summaryBox(r);
            renderSections(r);
            closePage();

            ByteArrayOutputStream out = new ByteArrayOutputStream();
            doc.save(out);
            doc.close();
            return out.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException("PDF error: " + e.getMessage(), e);
        }
    }

    private void renderSections(ScanResult r) throws IOException {
        // 0. Aviso de resultado parcial (módulos que não concluíram)
        partialResultSection(r);
        // 1. Issues (critical first)
        if (hasIssues(r)) issuesSection(r);
        // 2. CVE dedicated
        if (r.getCveFindings() != null && r.getCveFindings().stream().anyMatch(c -> c.getCvssScore() >= 7.0))
            cveSection(r);
        // 3. Transport
        transportSection(r);
        // 4. Headers
        if (r.getHeaders() != null && !r.getHeaders().isEmpty()) headersSection(r);
        // 4b. Related hosts headers (informational)
        if (r.getRelatedHostHeaders() != null && !r.getRelatedHostHeaders().isEmpty()) relatedHostsSection(r);
        // 5. Technology
        if (r.getTechFingerprint() != null) techSection(r);
        // 6. DNS
        if (r.getDnsSecurityResult() != null) dnsSection(r);
        // 7. Cert Transparency
        if (r.getCertTransparency() != null) certSection(r);
        // 8. Subdomain Takeover
        if (r.getSubdomainTakeover() != null && !r.getSubdomainTakeover().isEmpty()) takeoverSection(r);
        // 9. Cookies
        if (r.getCookieIssues() != null && !r.getCookieIssues().isEmpty()) cookieSection(r);
        // 10. HTTP Methods
        if (r.getDangerousHttpMethods() != null && !r.getDangerousHttpMethods().isEmpty()) methodsSection(r);
        // 11. Open Redirect
        if (r.getOpenRedirectFindings() != null && r.getOpenRedirectFindings().stream().anyMatch(OpenRedirectFinding::isVulnerable))
            redirectSection(r);
        // 12. Directory Listing
        if (r.getDirectoryListingFindings() != null && r.getDirectoryListingFindings().stream().anyMatch(DirectoryListingFinding::isListingEnabled))
            dirListSection(r);
        // 13. Open Ports
        if (r.getOpenPorts() != null && !r.getOpenPorts().isEmpty()) portsSection(r);
        // 14. Active checks
        if (r.isActiveMode() && (r.isInputSurfaceDetected() || r.isDbErrorLeakageSuspected() || r.isReflectedXssSuspected()))
            activeSection(r);
        // 15. CORS
        if (r.getCorsResult() != null && r.getCorsResult().temProblema()) corsSection(r);
        // 13a. CRLF Injection
        if (r.getCrlfFindings() != null && !r.getCrlfFindings().isEmpty()) crlfSection(r);
        // 13b. Source Map / Debug Exposure
        if (r.getSourceMapFindings() != null && !r.getSourceMapFindings().isEmpty()) sourceMapSection(r);
        // 14a. Host Header Injection
        if (r.getHostHeaderFindings() != null && !r.getHostHeaderFindings().isEmpty()) hostHeaderSection(r);
        // 14b. SSRF
        if (r.getSsrfFindings() != null && !r.getSsrfFindings().isEmpty()) ssrfSection(r);
        // 15. Path Traversal
        if (r.getPathTraversal() != null && !r.getPathTraversal().isEmpty()) pathTraversalSection(r);
        // 16. JWT Security
        if (r.getJwtSecurity() != null && !r.getJwtSecurity().isEmpty()) jwtSection(r);
        // 17. GraphQL Introspection
        if (r.getGraphQlIntrospection() != null && !r.getGraphQlIntrospection().isEmpty()) graphQlSection(r);
        // 18. API Docs Exposure
        if (r.getApiDocsExposure() != null && !r.getApiDocsExposure().isEmpty()) apiDocsSection(r);
        // 19. Changes
        if (r.getChanges() != null && !r.getChanges().isEmpty()) changesSection(r);
        // 20. Score breakdown
        if (r.getScore() != null && r.getScore().getNotes() != null && !r.getScore().getNotes().isEmpty())
            scoreBreakdown(r);
    }

    // ── Page management ───────────────────────────────────────────────────────

    private void openPage() throws IOException {
        PDPage page = new PDPage(PDRectangle.A4);
        doc.addPage(page);
        cs = new PDPageContentStream(doc, page);
        pageNo++;
        cy = PH - M;
    }

    private void closePage() throws IOException {
        fill(M, 28, CW, 0.5f, BORDER);
        String footerLeft = brandName.equals("CYBERAUDIT")
                ? "CyberAudit Security Report  —  Confidential"
                : brandName + " Security Report  —  Powered by CyberAudit  —  Confidential";
        txt(footerLeft, M, 18, normal, 7, MUTED);
        txtR("Page " + pageNo, PW - M, 18, normal, 7, MUTED);
        cs.close();
    }

    /** Garante {@code h} pontos livres na página. O título de seção pendente sai aqui, junto do conteúdo. */
    private void need(float h) throws IOException {
        String titulo = tituloPendente;
        tituloPendente = null;
        if (cy - h - (titulo != null ? ALTURA_TITULO : 0) < 55) {
            closePage();
            openPage();
        }
        if (titulo != null) desenhaTitulo(titulo);
    }

    // ── Cover header ──────────────────────────────────────────────────────────

    private void coverHeader(ScanResult r) throws IOException {
        fill(0, PH - 85, PW, 85, NAVY);
        fill(0, PH - 85, 4,  85, brandAccent);

        // ── Logo da empresa (canto direito) ──────────────────────────────────
        if (brandLogoBytes != null) {
            try {
                PDImageXObject logo = PDImageXObject.createFromByteArray(doc, brandLogoBytes, "logo");
                float maxH = 50f;
                float maxW = 120f;
                float scale = Math.min(maxW / logo.getWidth(), maxH / logo.getHeight());
                float lw = logo.getWidth()  * scale;
                float lh = logo.getHeight() * scale;
                cs.drawImage(logo, RX - lw, PH - 85 + (85 - lh) / 2f, lw, lh);
            } catch (Exception ignored) { /* logo inválido — ignora */ }
        }

        // ── Nome e subtítulo ──────────────────────────────────────────────────
        txt(brandName, LX, PH - 34, bold, 22, brandAccent);
        txt("Web Security Report", LX, PH - 52, normal, 11, WHITE);

        // ── Data e confidencial ───────────────────────────────────────────────
        String date = UserTimeZoneService.carimbo(zona);
        float rightX = brandLogoBytes != null ? RX - 130 : RX;
        txtR("Generated: " + date, rightX, PH - 38, normal, 8, MUTED);
        txtR("CONFIDENTIAL", rightX, PH - 52, bold, 7, MUTED);
        cy = PH - 100;
    }

    private void summaryBox(ScanResult r) throws IOException {
        String url = s(r.getFinalUrl() != null ? r.getFinalUrl() : r.getUrl());
        float urlW = CIW - 90;   // 90: coluna do tipo de scan e do status, à direita
        float extra = LH * Math.max(0, lineCount(url, mono, 9, urlW) - 1);
        float boxH = 82 + extra;
        fill(M, cy - boxH, CW, boxH, BGLIGHT);
        strokeRect(M, cy - boxH, CW, boxH, BORDER);
        fill(M, cy - boxH, 3, boxH, ACCENT);

        txt("TARGET", LX, cy - 12, bold, 7, MUTED);
        wrapTxt(url, LX, cy - 24, mono, 9, TEXT, urlW);

        // Scan type + status (right side, before cy update)
        String scanType = r.isActiveMode() ? "ACTIVE SCAN" : "PASSIVE SCAN";
        txtR(scanType, RX, cy - 14, bold, 8, MUTED);
        if (r.getHttpStatus() > 0)
            txtR("HTTP " + r.getHttpStatus(), RX, cy - 27, normal, 9, TEXT);
        cy -= extra;   // o resto da caixa desce junto com a URL

        if (r.getScore() != null) {
            int score = r.getScore().getScore();
            String risk = r.getScore().getRiskLevel() != null ? r.getScore().getRiskLevel().name() : "UNKNOWN";
            float[] rc  = riskColor(risk);
            // 38, e nao 42: os digitos de 20pt sobem 14,4pt acima da linha de base, entao
            // com 42 o topo do "8 / 100" encostava na base do rotulo — 0,6pt de folga.
            txt("SCORE", LX, cy - 38, bold, 7, MUTED);
            txt(score + " / 100", LX, cy - 57, bold, 20, rc);
            float bx = LX + sw(score + " / 100", bold, 20) + 12;
            float[] bgc = riskBg(risk);
            float bw = sw(risk, bold, 8) + 14;
            fill(bx, cy - 59, bw, 14, bgc);
            txt(risk, bx + 7, cy - 55, bold, 8, rc);
        }
        impactInSummary(r);
        cy -= boxH - extra + 12;

        // Severity distribution bar
        if (hasIssues(r)) severityDist(r.getScore().getIssues());
        cy -= 10;
    }

    /**
     * Rotulo de impacto na coluna direita da caixa, na mesma linha do score: um diz
     * quao fragil esta a configuracao, o outro o que esta em jogo — lado a lado.
     *
     * Escala quente propria (cinza, ambar, laranja, vermelho), a mesma da tela.
     * Frase a esquerda da pilula, na mesma linha de base, para nao crescer a caixa.
     * Pagina que nao foi lida (bloqueio, sem HTML, montada por JS) sai como NOT
     * DETERMINED com o motivo. Laudo anterior ao rotulo nao desenha nada: afirmar
     * SHOWCASE ali seria inventar.
     */
    private void impactInSummary(ScanResult r) throws IOException {
        ImpactLevel impact = r.getImpact();
        String level, phrase;
        float[] color, bg;
        if (impact != null) {
            level = impact.name();
            phrase = switch (impact) {
                case SHOWCASE -> "Fragile, no data at risk";
                case CONTACT  -> "Collects personal data without protection";
                case ACCOUNT  -> "Customer accounts exposed";
                case PAYMENT  -> "Payment data at risk";
            };
            color = switch (impact) {
                case SHOWCASE -> INFO_C;
                case CONTACT  -> MED;
                case ACCOUNT  -> HIGH;
                case PAYMENT  -> CRIT;
            };
            bg = impact == ImpactLevel.SHOWCASE ? BORDER
                    : riskBg(impact == ImpactLevel.CONTACT ? "MEDIUM" : impact == ImpactLevel.ACCOUNT ? "HIGH" : "CRITICAL");
        } else if (r.getImpactUndetermined() != null) {
            level = "NOT DETERMINED";
            phrase = switch (r.getImpactUndetermined()) {
                case HTTP_STATUS -> "Page could not be read (HTTP " + r.getHttpStatus() + ")";
                case EMPTY       -> "Page returned no HTML to read";
                case JS_RENDERED -> "Page rendered by JavaScript";
            };
            color = INFO_C;
            bg = BORDER;
        } else {
            return;
        }

        txtR("IMPACT", RX, cy - 38, bold, 7, MUTED);
        float bw = sw(level, bold, 8) + 14;
        fill(RX - bw, cy - 59, bw, 14, bg);
        txt(level, RX - bw + 7, cy - 55, bold, 8, color);
        txtR(phrase, RX - bw - 8, cy - 55, normal, 8, TEXT);
    }

    private void severityDist(List<SecurityIssue> issues) throws IOException {
        long nc = issues.stream().filter(i -> "CRITICAL".equals(i.getSeverity())).count();
        long nh = issues.stream().filter(i -> "HIGH".equals(i.getSeverity())).count();
        long nm = issues.stream().filter(i -> "MEDIUM".equals(i.getSeverity())).count();
        long nl = issues.stream().filter(i -> "LOW".equals(i.getSeverity())).count();
        long tot = nc + nh + nm + nl;
        if (tot == 0) return;

        // Bloco de largura cheia, na MOLDURA — e não na coluna de conteúdo.
        //
        // A barra fica empilhada entre a caixa de resumo e o cabeçalho da primeira
        // seção, ambos de M a PW-M. Recuá-la 8pt de cada lado para seguir a régua
        // do texto deixava justamente ela desalinhada das duas vizinhas — o olho
        // compara com o que está encostado, não com uma regra do documento. Rótulo
        // e legenda acompanham a barra, que é a borda de referência deles.

        txt("SEVERITY DISTRIBUTION", M, cy - 2, bold, 7, MUTED);
        cy -= 13;

        float bx = M, bh = 9;
        fill(bx, cy - bh, CW, bh, BORDER);
        if (nc > 0) { float w = CW * nc / tot; fill(bx, cy - bh, w, bh, CRIT); bx += w; }
        if (nh > 0) { float w = CW * nh / tot; fill(bx, cy - bh, w, bh, HIGH); bx += w; }
        if (nm > 0) { float w = CW * nm / tot; fill(bx, cy - bh, w, bh, MED);  bx += w; }
        if (nl > 0) { float w = CW * nl / tot; fill(bx, cy - bh, w, bh, LOW_C); }
        // 21, e nao 13: a legenda desenha o quadradinho 6pt ABAIXO da linha de
        // base (legend faz fill(x, y-6, ...)), entao um recuo igual ao de cima
        // colava a legenda na barra — 11pt de folga em cima contra 3pt embaixo.
        // Este valor iguala as duas folgas.
        cy -= 21;

        bx = M;
        if (nc > 0) { bx = legend(bx, cy, CRIT,  "CRITICAL " + nc); bx += 14; }
        if (nh > 0) { bx = legend(bx, cy, HIGH,  "HIGH "     + nh); bx += 14; }
        if (nm > 0) { bx = legend(bx, cy, MED,   "MEDIUM "   + nm); bx += 14; }
        if (nl > 0) {      legend(bx, cy, LOW_C, "LOW "       + nl); }
        cy -= 14;
    }

    private float legend(float x, float y, float[] col, String label) throws IOException {
        fill(x, y - 6, 7, 7, col);
        txt(label, x + 11, y, normal, 8, MUTED);
        return x + 11 + sw(label, normal, 8);
    }

    // ── Section header ────────────────────────────────────────────────────────

    private static final float ALTURA_TITULO = 40f;

    /**
     * Abre uma seção. O título só é desenhado no próximo {@link #need}, que já sabe a altura do
     * primeiro item: assim ele nunca fica sozinho no fim da página. Por isso, todo conteúdo de
     * seção começa por um {@code need}.
     */
    private void secHead(String title) {
        tituloPendente = title;
    }

    private void desenhaTitulo(String title) throws IOException {
        cy -= 10;
        fill(M,     cy - 18, CW, 18, DARK);
        fill(M,     cy - 18, 3,  18, ACCENT);
        txt(title,  LX,  cy - 13, bold, 9, WHITE);
        cy -= 30;  // 18px header + 12px gap (4pt clearance above bold cap-height)
    }

    // ── Key-value rows ────────────────────────────────────────────────────────

    private void kv(String key, String val) throws IOException { kv(key, val, TEXT); }

    private void kv(String key, String val, float[] col) throws IOException {
        if (val == null || val.isBlank()) return;
        int lines = lineCount(s(val), normal, 9, VW);
        need(LH * lines + 4);
        txt(key.toUpperCase(), LX, cy, normal, 7, MUTED);
        float lastY = wrapTxt(s(val), VX, cy, normal, 9, col, VW);
        cy = lastY - LH - 1;
    }

    private void kvBool(String key, boolean val, boolean goodIfTrue) throws IOException {
        kv(key, val ? "YES" : "NO", val == goodIfTrue ? OK : CRIT);
    }

    /**
     * Linha divisória, com folga suficiente para a PRÓXIMA linha de texto.
     *
     * Eram 8pt, e a régua da linha caía dentro da altura do texto seguinte: o
     * "Final score: 8 / 100" saía riscado no meio. O texto mais alto que aparece
     * logo depois de um separador é o negrito 11 do breakdown, cuja ascendente
     * sobe ~8pt acima da linha de base — por isso o recuo tem de ser uma linha
     * inteira, não meia.
     */
    private void sep() throws IOException {
        need(LH + 4);
        fill(LX, cy - 2, CIW, 0.4f, BORDER);
        cy -= LH;
    }


    /**
     * Rótulo dentro de uma caixa colorida, na linha de base corrente.
     *
     * A caixa sai da linha de base do texto. Cada seção desenhava as duas partes à mão, com a
     * caixa uma linha abaixo, e o CRITICAL branco sumia no fundo claro (BUG-45, cyberaudit-qa).
     */
    private void selo(String rotulo, float x, float largura, float sz, float[] fundo, float[] cor) throws IOException {
        fill(x, cy - 3, largura, 11, fundo);
        txt(rotulo, x + (largura - sw(rotulo, bold, sz)) / 2f, cy, bold, sz, cor);
    }

    // ── Faixa de fundo de uma linha ───────────────────────────────────────────

    /**
     * Abre a faixa cinza de uma linha, dimensionada pelo CONTEÚDO.
     *
     * A altura era escrita à mão em cada seção — {@code LH * 3}, {@code LH * 4} —
     * enquanto o texto de dentro quebra em 2, 3 ou 4 linhas conforme o tamanho.
     * Quando quebrava, o fim do conteúdo saía embaixo da faixa e encostava na
     * linha seguinte; foi o que apareceu em NETWORK EXPOSURE e nos CVEs.
     *
     * Também resolve um problema de quebra de página: o {@code need} do tamanho
     * inteiro roda ANTES de pintar o fundo, então a faixa não fica órfã no fim de
     * uma página com o conteúdo dela na página seguinte.
     *
     * Convenção de quem chama: cada linha desce exatamente {@code LH}, e o cy do
     * fim da linha é o valor devolvido — não o ponto onde o texto parou.
     *
     * @param linhas quantas linhas de texto serão desenhadas, título incluído
     * @return o cy que a seção deve assumir ao terminar a linha
     */
    private float faixa(int linhas) throws IOException {
        final float TOPO = 9f;   // topo da faixa -> linha de base da 1ª linha
        float altura = TOPO + LH * (linhas - 1) + 7f;
        need(altura + 8);
        float topo = cy;
        fill(M, topo - altura, CW, altura, BGLIGHT);
        cy = topo - TOPO;
        return topo - altura - 8;
    }

    /** Quantas linhas um valor de {@link #kv} ocupa; 0 quando ele nem é desenhado. */
    private int kvLinhas(String val) {
        return (val == null || val.isBlank()) ? 0 : lineCount(s(val), normal, 9, VW);
    }

    // ── Issue row ─────────────────────────────────────────────────────────────

    private void issueRow(SecurityIssue issue) throws IOException {
        final float FBW = 58f;
        final float TX  = LX + FBW + 8;  // M+74 — badge right edge + 8px gap
        // Impact/Fix labels sit at TX; value at TX+IL, same column as title
        final float IL  = sw("Impact: ", bold, 7);   // ~32px — avoids hardcoded guesses

        String rec0 = issue.getRecommendation() != null
                ? issue.getRecommendation().replaceAll("\\s*Ref:\\s*https?://\\S+", "").trim() : "";

        // All widths relative to TX so height estimate matches actual rendering
        float txtW  = RX - TX;                     // title wrap width
        float valW  = RX - TX - IL;                // impact/fix value wrap width

        int titleLines  = lineCount(s(issue.getTitle()), bold, 9, txtW);
        int impactLines = issue.getImpact() != null && !issue.getImpact().isBlank()
                ? lineCount(s(issue.getImpact()), normal, 8, valW) : 0;
        int fixLines    = !rec0.isBlank() ? lineCount(s(rec0), normal, 8, valW) : 0;
        int totalLines  = 1 + titleLines
                + (impactLines > 0 ? impactLines : 0)
                + (fixLines    > 0 ? fixLines    : 0);
        need(LH * totalLines + 14);

        float[] sc = sevColor(issue.getSeverity());
        float[] sb = sevBg(issue.getSeverity());
        float startY = cy;

        selo(issue.getSeverity(), LX, FBW, 7, sb, sc);

        float titleX = TX;
        if (issue.getId() != null && issue.getId().startsWith("CVE_")) {
            selo("CVE", titleX, 28, 7, new float[]{0.88f, 0.93f, 0.99f}, LOW_C);
            titleX += 34;
        }

        float lastY = wrapTxt(s(issue.getTitle()), titleX, cy, bold, 9, TEXT, RX - titleX);
        cy = lastY - LH;

        // Impact / Fix: labels at TX (same column as title), values at TX+IL
        if (issue.getImpact() != null && !issue.getImpact().isBlank()) {
            txt("Impact: ", TX, cy, bold, 7, MUTED);
            lastY = wrapTxt(s(issue.getImpact()), TX + IL, cy, normal, 8, MUTED, valW);
            cy = lastY - LH;
        }
        if (!rec0.isBlank()) {
            txt("Fix: ", TX, cy, bold, 7, MUTED);
            lastY = wrapTxt(s(rec0), TX + IL, cy, normal, 8, MUTED, valW);
            cy = lastY - LH;
        }

        fill(M, cy, 3, startY - cy + LH, sc);
        fill(M, cy - 1, CW, 0.3f, BORDER);
        // LH+1, e nao 5: o titulo da issue seguinte e negrito 9, cuja ascendente
        // sobe ~6,5pt acima da linha de base. Com 5pt de recuo, a divisoria passava
        // POR DENTRO do titulo de baixo — era o risco em "Permissions-Policy ausente".
        cy -= LH + 1;
    }

    // ── CVE row ───────────────────────────────────────────────────────────────

    /**
     * Linha de CVE, com a faixa de fundo medida pelo CONTEÚDO.
     *
     * A altura era fixa em 3 linhas enquanto a descrição quebra em 2, 3 ou 4: o
     * "Published" caía fora da própria faixa cinza e encostava na linha seguinte.
     * E a linha de base do título ficava EM CIMA da borda da caixa, então o texto
     * saía metade dentro, metade fora. Agora a caixa é dimensionada como no
     * issueRow — conta as linhas antes de desenhar — e o conteúdo começa uma
     * altura de ascendente abaixo do topo.
     */
    private void cveRow(CVEFinding cve) throws IOException {
        String desc = cve.getDescription() != null && !cve.getDescription().isBlank()
                ? s(cve.getDescription()) : null;

        int linhas = 1                                                   // selo + id + CVSS
                + (cve.getAffectedSoftware() != null ? 1 : 0)
                + (desc != null ? lineCount(desc, normal, 8, RX - LX2) : 0)
                + (cve.getPublishedDate() != null ? 1 : 0);

        float[] sc = sevColor(cve.getSeverity());
        float[] sb = sevBg(cve.getSeverity());

        float fim = faixa(linhas);

        final float FBW_CV = 58f;
        selo(cve.getSeverity(), LX, FBW_CV, 7, sb, sc);

        float cx2 = LX + FBW_CV + 8;
        txt(s(cve.getCveId()), cx2, cy, bold, 10, TEXT);
        float cx3 = cx2 + sw(s(cve.getCveId()), bold, 10) + 8;
        String cvssLabel = "CVSS " + String.format("%.1f", cve.getCvssScore());
        selo(cvssLabel, cx3, sw(cvssLabel, bold, 8) + 10, 8, sb, sc);
        cy -= LH;

        if (cve.getAffectedSoftware() != null) {
            txt("Software", LX2, cy, bold, 7, MUTED);
            txt(s(cve.getAffectedSoftware()), VX, cy, normal, 9, TEXT);
            cy -= LH;
        }
        if (desc != null) {
            float ultima = wrapTxt(desc, LX2, cy, normal, 8, MUTED, RX - LX2);
            cy = ultima - LH;
        }
        if (cve.getPublishedDate() != null) {
            txt("Published", LX2, cy, bold, 7, MUTED);
            txt(s(cve.getPublishedDate()), VX, cy, normal, 8, MUTED);
        }

        // Fecha pela caixa, e não pelo ponto onde o texto parou: as duas coisas
        // divergiam justamente quando a descrição tinha mais de uma linha.
        cy = fim;
    }

    // ── Section renderers ─────────────────────────────────────────────────────

    private void issuesSection(ScanResult r) throws IOException {
        List<SecurityIssue> sorted = new ArrayList<>(r.getScore().getIssues());
        sorted.sort(Comparator.comparingInt(i -> sevOrder(i.getSeverity())));
        secHead("ISSUES  —  " + sorted.size() + " finding(s)");
        for (SecurityIssue i : sorted) issueRow(i);
        cy -= 6;
    }

    private void cveSection(ScanResult r) throws IOException {
        List<CVEFinding> cves = r.getCveFindings().stream()
                .filter(c -> c.getCvssScore() >= 7.0)
                .sorted((a, b) -> Double.compare(b.getCvssScore(), a.getCvssScore()))
                .collect(Collectors.toList());
        secHead("CVE CORRELATION  —  " + cves.size() + " potential finding(s)  (CVSS >= 7.0)");
        need(LH * 2);
        float ny = wrapTxt(s("Potential: correlation based on the reported banner version - may be a "
                        + "false positive if the vendor backported the fix without changing the "
                        + "version number. Confirm the exact version before acting."),
                LX, cy, normal, 7, MUTED, CIW);
        // Uma linha inteira: com 6pt, a ascendente do negrito 10 do primeiro CVE subia
        // POR CIMA da ultima linha da nota — era o "Confirm the exact version before
        // acting." aparecendo riscado pelo "CVE-2024-3566".
        cy = ny - LH - 2;
        for (CVEFinding c : cves) cveRow(c);
        cy -= 6;
    }

    private void transportSection(ScanResult r) throws IOException {
        secHead("TRANSPORT SECURITY");
        if (r.getSslInfo() != null) {
            kvBool("HTTPS supported",   r.getSslInfo().isHttps(), true);
            kvBool("Certificate valid", r.getSslInfo().isValid(),  true);
            kv("Certificate expiration", o(r.getSslInfo().getExpirationDate()));
            kv("Days remaining",         o(r.getSslInfo().getDaysRemaining()));
        }
        kvBool("Redirects to HTTPS", r.isRedirectsToHttps(), true);
        if (r.getTlsDetails() != null) {
            TlsDetails tls = r.getTlsDetails();
            kv("TLS protocol",  tls.getNegotiatedProtocol());
            kv("Cipher suite",  tls.getCipherSuite());
            kvBool("Weak protocol", tls.isWeakProtocol(), false);
            if (tls.getMessage() != null && !tls.getMessage().isBlank())
                kv("Note", tls.getMessage());
        }
        cy -= 6;
    }

    private void headersSection(ScanResult r) throws IOException {
        secHead(r.getAnalyzedHost() != null && !r.getAnalyzedHost().isBlank()
                ? "SECURITY HEADERS  —  " + r.getAnalyzedHost()
                : "SECURITY HEADERS");
        platformHeaderNote(r);
        kv("Server version exposed", o(r.isServerVersionExposed()), r.isServerVersionExposed() ? CRIT : OK);
        for (Map.Entry<String, String> e : r.getHeaders().entrySet()) {
            kv(e.getKey(), e.getValue());
        }
        cy -= 6;
    }

    /**
     * Nota, no laudo do cliente, de que parte dos cabeçalhos é servida pela
     * plataforma de loja (VTEX, Shopify, Nuvemshop…) e pode estar fora do controle
     * do lojista. Só aparece quando há cabeçalho pendente — sem pendência não há de
     * quem "dividir a responsabilidade".
     */
    private void platformHeaderNote(ScanResult r) throws IOException {
        String plat = r.getManagedPlatform();
        if (plat == null || plat.isBlank()) return;
        boolean anyPending = r.getHeaders() != null && r.getHeaders().values().stream()
                .anyMatch(v -> v != null && !v.startsWith("OK"));
        if (!anyPending) return;

        String note = "Served on the " + plat + " platform - some of these headers are the "
                + "platform's responsibility and may be outside the store owner's control.";
        need(2 * LH);
        cy = wrapTxt(note, LX, cy, normal, 8, MUTED, CIW) - LH - 2;
    }

    private void relatedHostsSection(ScanResult r) throws IOException {
        secHead("RELATED HOSTS  —  security headers (informational, not scored)");
        for (RelatedHostHeaders rh : r.getRelatedHostHeaders()) {
            need(LH + 4);
            txt(s(rh.getHost()), LX, cy, bold, 9, TEXT);
            txtR(rh.getMissingCount() + " missing", RX, cy, normal, 8, MUTED);
            cy -= LH + 2;
            if (rh.getHeaders() != null)
                for (Map.Entry<String, String> e : rh.getHeaders().entrySet())
                    kv(e.getKey(), e.getValue());
            cy -= 4;
        }
        cy -= 6;
    }

    private void techSection(ScanResult r) throws IOException {
        TechFingerprintResult t = r.getTechFingerprint();
        if (t == null) return;
        boolean hasAny = t.getWebServer() != null || t.getBackend() != null || t.getFramework() != null
                || t.getCms() != null || t.getCdn() != null || t.getLanguage() != null
                || (t.getLibraries() != null && !t.getLibraries().isEmpty())
                || (t.getDetectedVersions() != null && !t.getDetectedVersions().isEmpty());
        if (!hasAny) return;
        secHead("TECHNOLOGY FINGERPRINT");
        kv("Web server", t.getWebServer());
        kv("Backend",    t.getBackend());
        kv("Framework",  t.getFramework());
        kv("CMS",        t.getCms());
        kv("CDN",        t.getCdn());
        kv("Language",   t.getLanguage());
        if (t.getLibraries() != null && !t.getLibraries().isEmpty())
            kv("Libraries", String.join(", ", t.getLibraries()));
        if (t.getDetectedVersions() != null && !t.getDetectedVersions().isEmpty()) {
            sep();
            txt("DETECTED VERSIONS", LX, cy, bold, 7, MUTED);
            cy -= LH + 2;
            for (Map.Entry<String, String> e : t.getDetectedVersions().entrySet())
                kv(e.getKey(), e.getValue());
        }
        cy -= 6;
    }

    private void dnsSection(ScanResult r) throws IOException {
        DnsSecurityResult dns = r.getDnsSecurityResult();
        if (dns == null) return;
        secHead("DNS SECURITY  /  RECONNAISSANCE");
        kv("SPF policy",   o(dns.getSpfPolicy()));
        kv("SPF record",   dns.getSpfRecord());
        kv("DMARC policy", o(dns.getDmarcPolicy()));
        kv("DMARC record", dns.getDmarcRecord());
        kvBool("DKIM found",  dns.isDkimHintFound(), true);
        if (dns.getDkimSelector() != null) kv("DKIM selector", dns.getDkimSelector());
        kvBool("CAA present", dns.isCaaPresent(), true);
        if (dns.getCaaRecord() != null) kv("CAA record", dns.getCaaRecord());
        if (dns.getMxRecords() != null && !dns.getMxRecords().isEmpty())
            kv("MX records", String.join(", ", dns.getMxRecords()));
        String risk = dns.getEmailSpoofingRisk();
        kv("Email spoofing risk", risk,
                "HIGH".equals(risk) ? CRIT : "MEDIUM".equals(risk) ? MED : OK);
        if (dns.getSummary() != null) kv("Summary", dns.getSummary());
        cy -= 6;
    }

    private void certSection(ScanResult r) throws IOException {
        CertTransparencyResult ct = r.getCertTransparency();
        if (ct == null) return;
        secHead("CERTIFICATE TRANSPARENCY");
        kv("Total certificates",  o(ct.getTotalCertificates()));
        kv("Unique subdomains",   o(ct.getUniqueSubdomains()));
        kv("Most recent issuance",ct.getMostRecentIssuance());
        kv("Oldest issuance",     ct.getOldestIssuance());
        kvBool("Wildcard detected",  ct.isWildcardDetected(), false);
        kvBool("Unexpected issuer",  ct.isUnexpectedIssuer(), false);
        kvBool("Recently issued",    ct.isRecentlyIssued(),   true);
        if (ct.getIssuers() != null && !ct.getIssuers().isEmpty())
            kv("Certificate issuers", String.join(", ", ct.getIssuers()));
        if (ct.getDiscoveredSubdomains() != null && !ct.getDiscoveredSubdomains().isEmpty()) {
            sep();
            txt("DISCOVERED SUBDOMAINS (" + ct.getDiscoveredSubdomains().size() + ")", LX, cy, bold, 7, MUTED);
            cy -= LH + 2;
            for (String sub : ct.getDiscoveredSubdomains()) {
                need(LH);
                txt("•  " + s(sub), LX2, cy, mono, 8, TEXT);
                cy -= LH;
            }
        }
        cy -= 6;
    }

    private void takeoverSection(ScanResult r) throws IOException {
        secHead("SUBDOMAIN TAKEOVER");
        for (SubdomainTakeoverFinding f : r.getSubdomainTakeover()) {
            float[] sc = sevColor(f.getSeverity());
            float[] sb = sevBg(f.getSeverity());
            final float bw = 58f;
            float fim = faixa(1 + kvLinhas(f.getCnameTarget())
                                + kvLinhas(f.getService())
                                + kvLinhas(f.getStatus())
                                + kvLinhas(f.getVulnerability()));
            selo(f.getSeverity(), LX, bw, 7, sb, sc);
            txt(s(f.getSubdomain()), LX + bw + 8, cy, bold, 9, TEXT);
            cy -= LH;
            kv("CNAME target",  f.getCnameTarget());
            kv("Service",       f.getService());
            kv("Status",        f.getStatus(), "VULNERABLE".equals(f.getStatus()) ? CRIT : MED);
            if (f.getVulnerability() != null) kv("Vulnerability", f.getVulnerability());
            cy = fim;
        }
        cy -= 6;
    }

    private void cookieSection(ScanResult r) throws IOException {
        secHead("COOKIE SECURITY");
        for (CookieFinding cf : r.getCookieIssues()) {
            float[] sc = sevColor(cf.getRisk());
            float[] sb = sevBg(cf.getRisk());
            final float bw = 58f;
            float fim = faixa(1 + kvLinhas(o(cf.isHttpOnly()))
                                + kvLinhas(o(cf.isSecure()))
                                + kvLinhas(cf.getSameSite())
                                + kvLinhas(cf.getIssues()));
            selo(cf.getRisk(), LX, bw, 7, sb, sc);
            txt(s(cf.getName()), LX + bw + 8, cy, bold, 9, TEXT);
            cy -= LH;
            kv("HttpOnly", o(cf.isHttpOnly()), cf.isHttpOnly() ? OK : CRIT);
            kv("Secure",   o(cf.isSecure()),   cf.isSecure()   ? OK : CRIT);
            kv("SameSite", cf.getSameSite());
            if (cf.getIssues() != null && !cf.getIssues().isBlank()) kv("Issues", cf.getIssues());
            cy = fim;
        }
        cy -= 6;
    }

    private void partialResultSection(ScanResult r) throws IOException {
        if (r.getModuleStatus() == null) return;
        List<String> degraded = r.getModuleStatus().entrySet().stream()
                .filter(e -> "TIMEOUT".equals(e.getValue()) || "ERROR".equals(e.getValue()))
                .map(e -> e.getKey() + " (" + e.getValue() + ")")
                .collect(Collectors.toList());
        if (degraded.isEmpty()) return;

        secHead("PARTIAL RESULT  —  " + degraded.size() + " check(s) not completed");
        need(LH * 2);
        float y = wrapTxt(s("These checks did not complete (timeout/error). Absence of findings "
                + "in these modules does NOT mean absence of risk."),
                LX, cy, normal, 8, MUTED, CIW);
        cy = y - LH;
        for (String d : degraded) {
            need(LH);
            txt(s("- " + d), LX2, cy, normal, 9, TEXT);
            cy -= LH;
        }
        cy -= 6;
    }

    private void methodsSection(ScanResult r) throws IOException {
        secHead("DANGEROUS HTTP METHODS");
        for (HttpMethodFinding m : r.getDangerousHttpMethods()) {
            need(LH * 2 + 8);
            float[] sc = sevColor(m.getSeverity());
            final float bw = 58f;
            selo(m.getSeverity(), LX, bw, 7, sevBg(m.getSeverity()), sc);
            final float methTX = LX + bw + 8;
            txt(s(m.getMethod()), methTX, cy, bold, 10, TEXT);
            txt("HTTP " + m.getStatusCode(), methTX + sw(s(m.getMethod()), bold, 10) + 8, cy, normal, 8, MUTED);
            cy -= LH + 3;
            if (m.getRisk() != null) kv("Risk", m.getRisk());
            cy -= 3;
        }
        cy -= 6;
    }

    private void redirectSection(ScanResult r) throws IOException {
        List<OpenRedirectFinding> vuln = r.getOpenRedirectFindings().stream()
                .filter(OpenRedirectFinding::isVulnerable).collect(Collectors.toList());
        if (vuln.isEmpty()) return;
        secHead("OPEN REDIRECT");
        for (OpenRedirectFinding f : vuln) {
            need(LH * (lineCount(s(f.getTestedUrl()), mono, 8, RX - (LX + 58f + 8)) + 2) + 8);
            float[] sc = sevColor(f.getSeverity());
            final float bw = 58f;
            selo(f.getSeverity(), LX, bw, 7, sevBg(f.getSeverity()), sc);
            float lastRedY = wrapTxt(s(f.getTestedUrl()), LX + bw + 8, cy, mono, 8, TEXT, RX - (LX + bw + 8));
            cy = lastRedY - LH + 1;
            kv("Redirected to", f.getRedirectedTo());
            kv("Parameter",     f.getParameter());
            cy -= 3;
        }
        cy -= 6;
    }

    private void dirListSection(ScanResult r) throws IOException {
        List<DirectoryListingFinding> on = r.getDirectoryListingFindings().stream()
                .filter(DirectoryListingFinding::isListingEnabled).collect(Collectors.toList());
        if (on.isEmpty()) return;
        secHead("DIRECTORY LISTING");
        for (DirectoryListingFinding f : on) {
            need(LH * 2 + 8);
            float[] sc = sevColor(f.getSeverity());
            final float bw = 58f;
            selo(f.getSeverity(), LX, bw, 7, sevBg(f.getSeverity()), sc);
            txt(s(f.getPath()), LX + bw + 8, cy, mono, 9, TEXT);
            txtR("HTTP " + f.getStatusCode(), RX, cy, normal, 8, MUTED);
            cy -= LH + 3;
            if (f.getEvidence() != null && !f.getEvidence().isBlank()) kv("Evidence", f.getEvidence());
            cy -= 3;
        }
        cy -= 6;
    }

    private void portsSection(ScanResult r) throws IOException {
        secHead("NETWORK EXPOSURE  —  " + r.getOpenPorts().size() + " open port(s)");
        if (r.isSharedHostingPorts()) {
            String note = "Ports typical of shared hosting (cPanel) - FTP, mail and DNS are the "
                    + "hosting server's services, usually outside the site owner's control. Focus "
                    + "on the real risks, such as plaintext FTP.";
            need(2 * LH);
            cy = wrapTxt(note, LX, cy, normal, 8, MUTED, CIW) - 6;
        }
        for (PortFinding p : r.getOpenPorts()) {
            float[] sc = sevColor(p.getSeverity());
            final float bw = 58f;
            float fim = faixa(1 + kvLinhas(p.getLatencyMs() + " ms")
                                + kvLinhas(p.getImpact())
                                + kvLinhas(p.getRecommendation()));
            selo(p.getSeverity(), LX, bw, 7, sevBg(p.getSeverity()), sc);
            final float portTX = LX + bw + 8;   // fixed column for port title
            txt("Port " + p.getPort(), portTX, cy, bold, 10, TEXT);
            txt(s(p.getService()), portTX + sw("Port " + p.getPort(), bold, 10) + 8, cy, normal, 9, MUTED);
            txtR("state: " + p.getState(), RX, cy, normal, 8, MUTED);
            cy -= LH;
            kv("Latency",        p.getLatencyMs() + " ms");
            kv("Impact",         p.getImpact());
            kv("Recommendation", p.getRecommendation());
            cy = fim;
        }
        cy -= 6;
    }

    private void activeSection(ScanResult r) throws IOException {
        secHead("ACTIVE CHECKS");
        kv("Input surface detected",  o(r.isInputSurfaceDetected()),    r.isInputSurfaceDetected()    ? HIGH : OK);
        kvSonda(r, ScanCheck.DB_ERROR,      "DB error leakage",        r.isDbErrorLeakageSuspected());
        kvSonda(r, ScanCheck.REFLECTED_XSS, "Reflected XSS suspected", r.isReflectedXssSuspected());
        if (r.getWafDetectionResult() != null && r.getWafDetectionResult().isDetected()) {
            sep();
            WafDetectionResult waf = r.getWafDetectionResult();
            // Sem provedor (WAF achado só pelo bloqueio do payload) a linha sumia: o kv pula valor nulo.
            kv("WAF/CDN detected",  waf.getProvider() != null ? waf.getProvider() : "unidentified", OK);
            kv("WAF confidence",    waf.getConfidence());
            kv("Probe response",    waf.getProbeResponse());
            if (waf.getEvidence() != null) kv("Evidence", waf.getEvidence());
        }
        cy -= 6;
    }

    /** Sem resposta do site, "false" em verde afirmaria um teste que não concluiu (BUG-25). */
    private void kvSonda(ScanResult r, ScanCheck check, String key, boolean suspeito) throws IOException {
        if (r.semVeredito(check)) kv(key, "not verified", MED);
        else kv(key, o(suspeito), suspeito ? CRIT : OK);
    }

    private void corsSection(ScanResult r) throws IOException {
        CorsResult c = r.getCorsResult();
        secHead("CORS ANALYSIS");
        kv("Allow-Origin",       c.getAllowOriginValue(), c.isWildcardOrigin() ? CRIT : TEXT);
        kvBool("Wildcard origin",      c.isWildcardOrigin(),     false);
        kvBool("Reflects origin",      c.isReflectsOrigin(),     false);
        kvBool("Credentials allowed",  c.isCredentialsAllowed(), false);
        kvBool("Null origin accepted", c.isNullOriginAccepted(), false);
        if (c.getMessage() != null) kv("Assessment", c.getMessage());
        cy -= 6;
    }


    private void crlfSection(ScanResult r) throws IOException {
        secHead("CRLF INJECTION");
        for (CrlfFinding crlf : r.getCrlfFindings()) {
            float fim = faixa(1 + kvLinhas(crlf.getPayload()) + kvLinhas(crlf.getEvidence() != null ? crlf.getEvidence() : "n/a"));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            selo("HIGH", LX, FBW, 7, HIGH, WHITE);
            txt("param: " + s(crlf.getParameter()) + "  [" + s(crlf.getInjectionType()) + "]", TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("Payload",  crlf.getPayload());
            kv("Evidence", crlf.getEvidence() != null ? crlf.getEvidence() : "n/a");
            cy = fim;
        }
        cy -= 6;
    }

        private void sourceMapSection(ScanResult r) throws IOException {
        secHead("SOURCE MAP / DEBUG EXPOSURE");
        for (SourceMapFinding sm : r.getSourceMapFindings()) {
            float fim = faixa(1 + kvLinhas(sm.getUrl()) + kvLinhas(sm.getEvidence() != null ? sm.getEvidence() : "n/a"));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            float[] sc = sevColor(sm.getSeverity());
            float[] sb = sevBg(sm.getSeverity());
            selo(sm.getSeverity(), LX, FBW, 7, sb, sc);
            txt("[" + s(sm.getType()) + "]", TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("URL",      sm.getUrl());
            kv("Evidence", sm.getEvidence() != null ? sm.getEvidence() : "n/a");
            cy = fim;
        }
        cy -= 6;
    }

        private void hostHeaderSection(ScanResult r) throws IOException {
        secHead("HOST HEADER INJECTION");
        for (HostHeaderFinding hh : r.getHostHeaderFindings()) {
            float fim = faixa(1 + kvLinhas(hh.getInjectedValue()) + kvLinhas(hh.getEvidence() != null ? hh.getEvidence() : "n/a"));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            float[] sc = sevColor("HIGH");
            float[] sb = sevBg("HIGH");
            selo("HIGH", LX, FBW, 7, sb, sc);
            txt(s(hh.getInjectedHeader()) + "  →  reflected in " + s(hh.getReflectionPoint()), TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("Injected",   hh.getInjectedValue());
            kv("Evidence",   hh.getEvidence() != null ? hh.getEvidence() : "n/a");
            cy = fim;
        }
        cy -= 6;
    }

        private void ssrfSection(ScanResult r) throws IOException {
        secHead("SSRF — SERVER-SIDE REQUEST FORGERY");
        for (SsrfFinding ssrf : r.getSsrfFindings()) {
            float fim = faixa(1 + kvLinhas(ssrf.getIndicator()) + kvLinhas(ssrf.getPayload()) + kvLinhas(ssrf.getEvidence() != null ? ssrf.getEvidence() : "n/a"));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            selo("CRITICAL", LX, FBW, 7, CRIT, WHITE);
            txt("param: " + s(ssrf.getParameter()), TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("Indicator", ssrf.getIndicator());
            kv("Payload",   ssrf.getPayload());
            kv("Evidence",  ssrf.getEvidence() != null ? ssrf.getEvidence() : "n/a");
            cy = fim;
        }
        cy -= 6;
    }

        private void pathTraversalSection(ScanResult r) throws IOException {
        secHead("PATH TRAVERSAL / LFI");
        for (PathTraversalFinding pt : r.getPathTraversal()) {
            float fim = faixa(1 + kvLinhas(pt.getPayload()) + kvLinhas(pt.getEvidence() != null ? pt.getEvidence() : "n/a"));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            selo("CRITICAL", LX, FBW, 7, CRIT, WHITE);
            txt("param: " + s(pt.getParameter()) + "  →  " + s(pt.getTarget()), TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("Payload",  pt.getPayload());
            kv("Evidence", pt.getEvidence() != null ? pt.getEvidence() : "n/a");
            cy = fim;
        }
        cy -= 6;
    }

    private void jwtSection(ScanResult r) throws IOException {
        secHead("JWT SECURITY");
        for (JwtSecurityFinding jwt : r.getJwtSecurity()) {
            int linhas = 1 + 3;   // titulo + Expiry/Issuer/Audience, uma linha cada
            if (jwt.getIssues() != null)
                for (String issue : jwt.getIssues()) linhas += kvLinhas(issue);
            float[] sc = sevColor(jwt.getSeverity());
            float[] sb = sevBg(jwt.getSeverity());
            float fim = faixa(linhas);
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            selo(jwt.getSeverity(), LX, FBW, 7, sb, sc);
            txt(s(jwt.getSource()) + "  (alg=" + s(jwt.getAlgorithm()) + ")", TX, cy, bold, 9, TEXT);
            cy -= LH;
            String expStr = !jwt.isHasExpiry() ? "MISSING" : jwt.isExpired() ? "EXPIRED" : "present";
            float[] expCol = !jwt.isHasExpiry() || jwt.isExpired() ? CRIT : OK;
            kv("Expiry",   expStr, expCol);
            kv("Issuer",   jwt.isHasIssuer()   ? "present" : "missing",
                    jwt.isHasIssuer()   ? OK : MED);
            kv("Audience", jwt.isHasAudience() ? "present" : "missing",
                    jwt.isHasAudience() ? OK : MED);
            if (jwt.getIssues() != null) {
                for (String issue : jwt.getIssues()) kv("Issue", issue);
            }
            cy = fim;
        }
        cy -= 6;
    }

    private void graphQlSection(ScanResult r) throws IOException {
        secHead("GRAPHQL INTROSPECTION");
        for (GraphQlIntrospectionFinding gql : r.getGraphQlIntrospection()) {
            float[] sc = sevColor(gql.getSeverity());
            float[] sb = sevBg(gql.getSeverity());
            float fim = faixa(1 + 2                                    // titulo + Introspection/Playground
                    + (gql.getTypeCount() > 0 ? 1 : 0)
                    + kvLinhas(gql.getEvidence()));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            selo(gql.getSeverity(), LX, FBW, 7, sb, sc);
            txt(s(gql.getEndpoint()), TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("Introspection", o(gql.isIntrospectionEnabled()),
                    gql.isIntrospectionEnabled() ? CRIT : OK);
            kv("Playground",    o(gql.isPlaygroundExposed()),
                    gql.isPlaygroundExposed() ? CRIT : OK);
            if (gql.getTypeCount() > 0)
                kv("Types exposed", String.valueOf(gql.getTypeCount()));
            if (gql.getEvidence() != null) kv("Evidence", gql.getEvidence());
            cy = fim;
        }
        cy -= 6;
    }

    private void apiDocsSection(ScanResult r) throws IOException {
        secHead("API DOCUMENTATION EXPOSURE");
        for (ApiDocsExposureFinding f : r.getApiDocsExposure()) {
            float[] sc = sevColor(f.getSeverity());
            float[] sb = sevBg(f.getSeverity());
            float fim = faixa(1 + kvLinhas(f.getType()) + kvLinhas(f.getEvidence()) + kvLinhas(f.getDescription()));
            final float FBW = 58f;
            final float TX  = LX + FBW + 8;
            selo(f.getSeverity(), LX, FBW, 7, sb, sc);
            txt(s(f.getPath()), TX, cy, bold, 9, TEXT);
            cy -= LH;
            kv("Type",     f.getType());
            kv("Evidence", f.getEvidence());
            if (f.getDescription() != null) kv("Risk", f.getDescription());
            cy = fim;
        }
        cy -= 6;
    }

    private void changesSection(ScanResult r) throws IOException {
        secHead("CHANGES DETECTED  —  " + r.getChanges().size() + " change(s)");
        for (ScanChange ch : r.getChanges()) {
            float[] sc = sevColor(ch.getSeverity());
            final float bw = 58f;
            float fim = faixa(1 + kvLinhas(ch.getOldValue())
                                + kvLinhas(ch.getNewValue())
                                + kvLinhas(ch.getDescription()));
            selo(ch.getSeverity(), LX, bw, 7, sevBg(ch.getSeverity()), sc);
            final float chgTX = LX + bw + 8;
            txt("[" + s(ch.getChangeType()) + "]", chgTX, cy, bold, 8, sc);
            txt(s(ch.getCategory()) + "  /  " + s(ch.getField()),
                    chgTX + sw("[" + ch.getChangeType() + "]", bold, 8) + 8, cy, normal, 8, TEXT);
            cy -= LH;
            kv("Before", ch.getOldValue());
            kv("After",  ch.getNewValue(), OK);
            if (ch.getDescription() != null) kv("Note", ch.getDescription());
            cy = fim;
        }
        cy -= 6;
    }

    private void scoreBreakdown(ScanResult r) throws IOException {
        List<String> notes = r.getScore().getNotes();
        secHead("SCORE BREAKDOWN");
        need(2 * LH + 10);
        cy -= 4; // extra gap below section header
        txt("Starting score: 100 / 100", LX, cy, normal, 9, MUTED);
        cy -= LH + 6;
        for (String note : notes) {
            int noteLines = lineCount(s(note), normal, 9, RX - (LX + 10));
            need(LH * noteLines + 2);
            boolean deduction = note.contains(": -");
            float[] nc = deduction ? CRIT : OK;
            txt("•", LX, cy, normal, 9, nc);
            float lastNoteY = wrapTxt(s(note), LX + 10, cy, normal, 9, nc, RX - (LX + 10));
            cy = lastNoteY - LH;
        }
        sep();
        txt("Final score: " + r.getScore().getScore() + " / 100  [" +
                (r.getScore().getRiskLevel() != null ? r.getScore().getRiskLevel().name() : "") + "]",
                LX, cy, bold, 11, riskColor(r.getScore().getRiskLevel() != null ? r.getScore().getRiskLevel().name() : ""));
        cy -= LH + 4;
    }

    // ── Low-level drawing helpers ─────────────────────────────────────────────

    private void fill(float x, float y, float w, float h, float[] col) throws IOException {
        cs.setNonStrokingColor(new PDColor(col, PDDeviceRGB.INSTANCE));
        cs.addRect(x, y, w, h);
        cs.fill();
    }

    private void strokeRect(float x, float y, float w, float h, float[] col) throws IOException {
        cs.setStrokingColor(new PDColor(col, PDDeviceRGB.INSTANCE));
        cs.setLineWidth(0.5f);
        cs.addRect(x, y, w, h);
        cs.stroke();
    }

    private void txt(String str, float x, float y, PDType1Font f, float sz, float[] col) throws IOException {
        if (str == null || str.isBlank()) return;
        desenha(clip(PdfTexto.paraFonte(str, f), 110), x, y, f, sz, col);
    }

    private void desenha(String str, float x, float y, PDType1Font f, float sz, float[] col) throws IOException {
        cs.beginText();
        cs.setNonStrokingColor(new PDColor(col, PDDeviceRGB.INSTANCE));
        cs.setFont(f, sz);
        cs.newLineAtOffset(x, y);
        cs.showText(str);
        cs.endText();
    }

    private void txtR(String str, float rightX, float y, PDType1Font f, float sz, float[] col) throws IOException {
        if (str == null || str.isBlank()) return;
        float w = sw(str, f, sz);
        txt(str, rightX - w, y, f, sz, col);
    }

    // Returns y-baseline of the last line written
    private float wrapTxt(String text, float x, float y, PDType1Font f, float sz, float[] col, float maxW) throws IOException {
        List<String> linhas = quebra(text, f, sz, maxW);
        for (int i = 0; i < linhas.size(); i++)
            desenha(PdfTexto.paraFonte(linhas.get(i), f), x, y - i * LH, f, sz, col);
        return y - Math.max(0, linhas.size() - 1) * LH;
    }

    // Count how many lines text will occupy at given width
    private int lineCount(String text, PDType1Font f, float sz, float maxW) {
        return quebra(text, f, sz, maxW).size();
    }

    /**
     * Divide o texto em linhas que cabem em {@code maxW}. Palavra maior que a linha (URL, token)
     * continua na linha de baixo; acima de {@link #MAX_PALAVRA} letras, termina em "...".
     */
    private List<String> quebra(String text, PDType1Font f, float sz, float maxW) {
        List<String> linhas = new ArrayList<>();
        if (text == null || text.isBlank()) return linhas;
        StringBuilder linha = new StringBuilder();
        for (String word : text.strip().split("\\s+")) {
            String palavra = clip(word, MAX_PALAVRA);
            if (!linha.isEmpty() && sw(linha + " " + palavra, f, sz) > maxW) {
                linhas.add(linha.toString());
                linha.setLength(0);
            }
            if (!linha.isEmpty()) linha.append(' ');
            linha.append(palavra);
            while (linha.length() > 1 && sw(linha.toString(), f, sz) > maxW) {
                int n = 1;
                while (sw(linha.substring(0, n + 1), f, sz) <= maxW) n++;
                linhas.add(linha.substring(0, n));
                linha.delete(0, n);
            }
        }
        linhas.add(linha.toString());
        return linhas;
    }

    private float sw(String str, PDType1Font f, float sz) {
        if (str == null || str.isBlank()) return 0;
        try { return f.getStringWidth(PdfTexto.paraFonte(str, f)) / 1000f * sz; }
        catch (IOException e) { return str.length() * sz * 0.5f; }
    }

    // ── Utilities ─────────────────────────────────────────────────────────────

    private boolean hasIssues(ScanResult r) {
        return r.getScore() != null && r.getScore().getIssues() != null && !r.getScore().getIssues().isEmpty();
    }

    private String s(String text) {
        if (text == null) return "";
        return PdfTexto.legivel(text).replace("\r", "").replace("\t", "  ")
                .replace("ã","a").replace("â","a").replace("á","a").replace("à","a")
                .replace("ê","e").replace("é","e").replace("è","e")
                .replace("í","i").replace("î","i")
                .replace("õ","o").replace("ô","o").replace("ó","o").replace("ò","o")
                .replace("ú","u").replace("û","u").replace("ü","u")
                .replace("ç","c")
                .replace("Ã","A").replace("Â","A").replace("Á","A").replace("À","A")
                .replace("Ê","E").replace("É","E").replace("È","E")
                .replace("Í","I").replace("Î","I")
                .replace("Õ","O").replace("Ô","O").replace("Ó","O")
                .replace("Ú","U").replace("Û","U").replace("Ü","U")
                .replace("Ç","C")
                .replace("—","--").replace("–","-")
                .replace("’","'").replace("‘","'")
                .replace("“","\"").replace("”","\"")
                .replace("·",".").replace("•","*")
                .replaceAll("[^\\x00-\\x7E]","?");
    }

    private String o(Object obj) { return obj == null ? "" : obj.toString(); }

    private String clip(String str, int max) {
        return str.length() <= max ? str : str.substring(0, max - 3) + "...";
    }

    private float[] sevColor(String sev) {
        if (sev == null) return INFO_C;
        return switch (sev.toUpperCase()) {
            case "CRITICAL" -> CRIT;
            case "HIGH"     -> HIGH;
            case "MEDIUM"   -> MED;
            case "LOW"      -> LOW_C;
            default         -> INFO_C;
        };
    }

    private float[] sevBg(String sev) {
        if (sev == null) return new float[]{0.92f, 0.93f, 0.94f};
        return switch (sev.toUpperCase()) {
            case "CRITICAL" -> new float[]{0.98f, 0.91f, 0.91f};
            case "HIGH"     -> new float[]{0.99f, 0.94f, 0.89f};
            case "MEDIUM"   -> new float[]{0.99f, 0.97f, 0.87f};
            case "LOW"      -> new float[]{0.89f, 0.92f, 0.98f};
            default         -> new float[]{0.92f, 0.93f, 0.94f};
        };
    }

    private int sevOrder(String sev) {
        if (sev == null) return 4;
        return switch (sev.toUpperCase()) {
            case "CRITICAL" -> 0; case "HIGH" -> 1; case "MEDIUM" -> 2; case "LOW" -> 3; default -> 4;
        };
    }

    private float[] riskColor(String risk) {
        if (risk == null) return INFO_C;
        return switch (risk.toUpperCase()) {
            case "SECURE"   -> OK;
            case "LOW"      -> INFO_C;
            case "MEDIUM", "WARNING" -> MED;
            case "HIGH"     -> new float[]{1.0f, 0.42f, 0.21f};  // laranja
            case "CRITICAL" -> CRIT;
            default         -> INFO_C;
        };
    }

    private float[] riskBg(String risk) {
        if (risk == null) return BGLIGHT;
        return switch (risk.toUpperCase()) {
            case "SECURE"   -> new float[]{0.89f, 0.98f, 0.93f};
            case "LOW"      -> new float[]{0.88f, 0.94f, 1.00f};
            case "MEDIUM", "WARNING" -> new float[]{0.99f, 0.97f, 0.87f};
            case "HIGH"     -> new float[]{1.00f, 0.93f, 0.88f};
            case "CRITICAL" -> new float[]{0.98f, 0.91f, 0.91f};
            default         -> BGLIGHT;
        };
    }

    /**
     * Converte cor hex (#RRGGBB) para array float[3] no range 0-1.
     * Retorna ACCENT padrão se o formato for inválido.
     */
    private float[] hexToRgb(String hex) {
        try {
            String h = hex.startsWith("#") ? hex.substring(1) : hex;
            int r = Integer.parseInt(h.substring(0, 2), 16);
            int g = Integer.parseInt(h.substring(2, 4), 16);
            int b = Integer.parseInt(h.substring(4, 6), 16);
            return new float[]{ r / 255f, g / 255f, b / 255f };
        } catch (Exception e) {
            return ACCENT;
        }
    }
}
