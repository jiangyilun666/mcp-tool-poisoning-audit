param([string]$Manifest = "segments.json", [string]$OutDir = "tts", [int]$Rate = 1)
Add-Type -AssemblyName System.Speech
$items = Get-Content -Raw -Encoding UTF8 $Manifest | ConvertFrom-Json
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$s = New-Object System.Speech.Synthesis.SpeechSynthesizer
$s.SelectVoice('Microsoft Huihui Desktop')
$s.Rate = $Rate
$s.Volume = 100
foreach ($it in $items) {
  $path = Join-Path $OutDir ($it.id + ".wav")
  $s.SetOutputToWaveFile($path)
  $s.Speak($it.text)
  $s.SetOutputToNull()
  Write-Host ("wrote " + $path)
}
$s.Dispose()
