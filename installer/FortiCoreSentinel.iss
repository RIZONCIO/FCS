#define AppName "FortiCore Sentinel"
#ifndef AppVersion
#define AppVersion "1.0.0"
#endif
#define AppPublisher "RIZONCIO"
#define AppExeName "FortiCoreSentinel.exe"
#define ReleaseDirectory "..\dist\FortiCoreSentinel-" + AppVersion + "-windows"
#define VCRedistPath "..\redist\vc_redist.x64.exe"

#if FileExists(AddBackslash(SourcePath) + VCRedistPath)
  #define IncludeVCRedist
#endif

[Setup]
AppId={{FC1D8131-98F4-4D47-91C0-70D35A70A5C3}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={autopf}\FortiCoreSentinel
DefaultGroupName={#AppName}
UninstallDisplayIcon={app}\{#AppExeName}
SetupIconFile=..\img\Mascote-Urso-logo.ico
OutputDir=..\dist\installer
OutputBaseFilename=FortiCoreSentinel-{#AppVersion}-Setup
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
PrivilegesRequired=admin
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
Uninstallable=yes

[Tasks]
Name: "desktopicon"; Description: "Criar atalho na área de trabalho"; GroupDescription: "Atalhos:"
#ifdef IncludeVCRedist
Name: "installvcredist"; Description: "Instalar o Microsoft Visual C++ Redistributable x64 incluído"; GroupDescription: "Dependências opcionais:"; Flags: unchecked
#endif

[Files]
Source: "{#ReleaseDirectory}\FortiCoreSentinel\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#ReleaseDirectory}\README.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#ReleaseDirectory}\VERSION.txt"; DestDir: "{app}"; Flags: ignoreversion
#ifdef IncludeVCRedist
Source: "{#VCRedistPath}"; DestDir: "{tmp}"; Flags: deleteafterinstall; Tasks: installvcredist
#endif

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
#ifdef IncludeVCRedist
Filename: "{tmp}\vc_redist.x64.exe"; Parameters: "/install /norestart"; StatusMsg: "Instalando o Microsoft Visual C++ Redistributable selecionado..."; Flags: waituntilterminated; Tasks: installvcredist
#endif
Filename: "{app}\{#AppExeName}"; Description: "Iniciar {#AppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser
