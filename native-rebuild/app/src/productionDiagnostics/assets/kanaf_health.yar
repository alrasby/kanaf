rule Kanaf_ScannerHealth_Test { strings: $control = "Kanaf scanner health check: positive local control." ascii condition: $control }
