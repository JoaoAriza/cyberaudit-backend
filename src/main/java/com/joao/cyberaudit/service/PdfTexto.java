package com.joao.cyberaudit.service;

import org.apache.pdfbox.pdmodel.font.PDFont;

/**
 * Deixa um texto pronto para ser desenhado no PDF.
 *
 * As fontes padrão do PDF só têm as letras da Europa ocidental. Com qualquer outro sinal
 * (seta, emoji, cirílico, caractere de controle) o PDFBox lança erro e o laudo inteiro cai.
 * Por isso a limpeza fica no ponto em que o texto é desenhado e medido, e não em cada seção:
 * uma seção nova não tem como esquecer dela (BUG-44, cyberaudit-qa).
 */
final class PdfTexto {

    private PdfTexto() {}

    /** Troca os sinais que os nossos próprios textos usam por um equivalente que se lê. */
    static String legivel(String texto) {
        return texto.replace("→", "->").replace("⚠", "!").replace("\uFE0F", "");
    }

    /** O que a fonte não tem vira "?"; caractere de controle vira espaço. O resto fica igual. */
    static String paraFonte(String texto, PDFont fonte) {
        if (texto == null) return "";
        StringBuilder limpo = new StringBuilder(texto.length());
        legivel(texto).codePoints().forEach(c -> {
            if (c < 0x20)                                limpo.append(' ');
            else if (c < 0x7F || temNaFonte(c, fonte))   limpo.appendCodePoint(c);
            else                                         limpo.append('?');
        });
        return limpo.toString();
    }

    private static boolean temNaFonte(int c, PDFont fonte) {
        try {
            fonte.getStringWidth(Character.toString(c));
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
