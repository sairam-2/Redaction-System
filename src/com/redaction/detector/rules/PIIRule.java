package com.redaction.detector.rules;

import com.redaction.model.PIIEntity;
import java.util.List;

public interface PIIRule {
    String getCategory();
    List<PIIEntity> detect(String text);
}
