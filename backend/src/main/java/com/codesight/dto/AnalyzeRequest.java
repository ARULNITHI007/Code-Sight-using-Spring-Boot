package com.codesight.dto;
import jakarta.validation.constraints.NotBlank;
public record AnalyzeRequest(@NotBlank String code,String language,String mode,String scope,String fileName){}
