package com.redaction.detector.rules;

import com.redaction.model.PIIEntity;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * URL Detection Rule.
 * Detects HTTP/HTTPS URLs in text.
 */
public class URLRule implements PIIRule {
    private static final Pattern URL_PATTERN = Pattern.compile(
        "\\bhttps?://[A-Za-z0-9][-A-Za-z0-9+&@#/%?=~_|!:,.;]*[-A-Za-z0-9+&@#/%=~_|]",
        Pattern.CASE_INSENSITIVE);

    @Override
    public String getCategory() {
        return "URL";
    }

    @Override
    public List<PIIEntity> detect(String text) {
        List<PIIEntity> entities = new ArrayList<>();
        Matcher matcher = URL_PATTERN.matcher(text);
        while (matcher.find()) {
            entities.add(new PIIEntity(
                "url-" + matcher.start(), "URL", matcher.group(),
                matcher.start(), matcher.end(), 0.90,
                "Web URL Detected"));
        }
        return entities;
    }
}
