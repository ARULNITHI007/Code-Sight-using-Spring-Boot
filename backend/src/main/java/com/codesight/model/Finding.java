package com.codesight.model;
public record Finding(String id,String title,String description,String fix,String severity,String category,int line,String file,String status,String evidence){}
