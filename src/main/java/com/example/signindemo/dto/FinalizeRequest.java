package com.example.signindemo.dto;

import java.util.Map;
import lombok.Data;

@Data
public class FinalizeRequest {
    private Map<String,Object> step1;
    private Map<String,Object> step2;
    private Map<String,Object> step3;
    private Map<String,Object> step4;
    private String rcpt1;
    private String rcpt2;
    private String rcpt3;
    private String rcpt4;
}
