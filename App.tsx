
import React, { useState, useEffect, useRef } from 'react';
import { TerminalOutput } from './components/TerminalOutput';
import { analyzePduVulnerability, decodePdu, getGeneralEducationalInfo, getStkCommandInfo, simulateExfiltratedData, importStkParamsFromPdu, getLocalAiDeploymentScript } from './services/geminiService';
import { AnalysisResult, DecodedPdu, HistoryItem, StkCommand, StkBuilderParams, LocalAiSpec } from './types';

const MASTER_VERIFICATION_KEY = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWUsImlhdCI6MTUxNjIzOTAyMn0.KMUFsIDTnFmyG3nMiGM6H9FNFUROf3wh7SmqJp-QV30";

const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'analyzer' | 'stk' | 'termux' | 'ai_research' | 'audit'>('analyzer');
  const [pduInput, setPduInput] = useState('');
  const [importPdu, setImportPdu] = useState('');
  const [manualStkPayload, setManualStkPayload] = useState('');
  const [commandSearch, setCommandSearch] = useState('');
  const [userKey, setUserKey] = useState('');
  const [isVerified, setIsVerified] = useState(false);
  
  // Local AI Spec State
  const [aiSpec, setAiSpec] = useState<LocalAiSpec>({
    backend: 'Ollama',
    platform: 'Termux',
    model: 'llama3-8b-instruct'
  });

  // STK Builder State
  const [stkType, setStkType] = useState<'SAT_BROWSER' | 'PROACTIVE_SIM' | 'WIB'>('SAT_BROWSER');
  const [builderParams, setBuilderParams] = useState<StkBuilderParams>({
    commandType: 'DISPLAY TEXT',
    displayText: '',
    targetNumber: '',
    urlOrData: '',
    pinOrPassword: ''
  });

  const [history, setHistory] = useState<HistoryItem[]>([]);
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [currentAnalysis, setCurrentAnalysis] = useState<AnalysisResult | null>(null);
  const [decodedPdu, setDecodedPdu] = useState<DecodedPdu | null>(null);
  const [stkCommand, setStkCommand] = useState<StkCommand | null>(null);
  const [educationalContent, setEducationalContent] = useState<string>('');
  
  const scrollRef = useRef<HTMLDivElement>(null);
  const intervalRef = useRef<number | null>(null);
  const autoCommands = ['Get Location', 'Exfiltrate IMEI', 'Request Subscriber ID', 'Query Cell ID'];

  const commandLibrary = [
    { category: 'TELEPHONY', cmd: 'termux-sms-send -n 12345 "payload"', desc: 'Send SMS (Text or Binary Hex)' },
    { category: 'TELEPHONY', cmd: 'termux-sms-list', desc: 'List received SMS messages' },
    { category: 'TELEPHONY', cmd: 'termux-telephony-deviceinfo', desc: 'Get IMEI, SIM State, Network' },
    { category: 'TELEPHONY', cmd: 'termux-telephony-cellinfo', desc: 'Query Cell ID, LAC, and MNC' },
    { category: 'DATA', cmd: 'termux-clipboard-get', desc: 'Read system clipboard content' },
    { category: 'DATA', cmd: 'termux-clipboard-set "data"', desc: 'Write to system clipboard' },
    { category: 'DATA', cmd: 'termux-contact-list', desc: 'Dump all contacts in JSON format' },
    { category: 'PROTOCOL', cmd: 'python3 pdu_parse.py --hex [HEX]', desc: 'Parse PDU hex to protocol fields' },
    { category: 'PROTOCOL', cmd: 'xxd -r -p payload.hex | nc [IP] [PORT]', desc: 'Stream binary payload via Netcat' },
    { category: 'PROTOCOL', cmd: 'gammu sendsms EMS [NUM] -texthex [HEX]', desc: 'Send Binary/STK SMS via Gammu' },
    { category: 'SYSTEM', cmd: 'pkg install termux-api', desc: 'Install Android API bridge' },
    { category: 'SYSTEM', cmd: 'termux-setup-storage', desc: 'Grant filesystem access permissions' },
    { category: 'SYSTEM', cmd: 'termux-location -p network', desc: 'Request high-level device coordinates' },
    { category: 'SYSTEM', cmd: 'termux-vibrate -d 500', desc: 'Test hardware vibration response' },
  ];

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [history, currentAnalysis, stkCommand]);

  useEffect(() => {
    return () => {
      if (intervalRef.current) window.clearInterval(intervalRef.current);
    };
  }, []);

  const addLog = (content: string, type: HistoryItem['type'] = 'SYS_LOG') => {
    setHistory(prev => [...prev, {
      id: Math.random().toString(36).substr(2, 9),
      timestamp: Date.now(),
      type,
      content
    }]);
  };

  const educationalExamples = [
    {
      name: "Non-Root Setup Guide",
      type: "termux",
      description: "How to configure Termux for SMS research without requiring root access.",
      content: "Termux Setup (Non-Root):\n1. Install Termux:API app from F-Droid.\n2. Run: pkg install termux-api\n3. Grant SMS permissions in Android settings for Termux:API.\n4. Use: termux-sms-send -n [num] [msg]\n\nThis method uses the Android OS layer to send binary payloads, which is safer and doesn't risk bricking your baseband via direct root AT command access."
    },
    {
      name: "Clipboard Exfiltration",
      type: "audit",
      description: "Demonstrate how a 'Remove AI Logs' button can hide a clipboard leak command.",
      content: "Audit Alert: Stealth Data Access.\nAttackers often hide sensitive commands (like clipboard reading) behind 'Maintenance' or 'Cleanup' buttons.\n\nGo to the 'PRIVACY_AUDIT' tab to see this in action."
    },
    {
      name: "Manual PDU Analysis",
      type: "analyzer",
      pdu: "079144775810065011000A81100000000040",
      description: "Enter any raw hex string to see how the modem/SIM processes specific protocol headers."
    }
  ];

  const applyExample = (ex: any) => {
    if (ex.type === 'analyzer' && ex.pdu) {
      setActiveTab('analyzer');
      setPduInput(ex.pdu);
      addLog(`[EXAMPLE] Loaded ${ex.name} into Analyzer.`, 'SYS_LOG');
    } else if (ex.type === 'stk' && ex.params) {
      setActiveTab('stk');
      setStkType(ex.stk as any);
      setBuilderParams({
        ...builderParams,
        ...ex.params
      });
      addLog(`[EXAMPLE] Loaded ${ex.name} into STK Builder.`, 'SYS_LOG');
    } else if (ex.type === 'termux' || ex.type === 'ai_research' || ex.type === 'audit') {
      setActiveTab(ex.type);
      setEducationalContent(ex.content);
      addLog(`[INFO] Displaying ${ex.name}.`, 'SYS_LOG');
    }
  };

  const handleVerifyKey = () => {
    if (userKey === MASTER_VERIFICATION_KEY) {
      setIsVerified(true);
      addLog("[AUTH] Identity verified. Functional audit mode enabled.", "SUCCESS");
    } else {
      setIsVerified(false);
      addLog("[AUTH] SECURITY FAULT: Verification key mismatch.", "RECV_DATA");
    }
  };

  const handleSelfClipboardExtraction = async () => {
    if (!isVerified) {
      addLog("[AUDIT] Access Denied: Please provide verification key in 'PRIVACY_AUDIT' tab.", "RECV_DATA");
      return;
    }

    setIsAnalyzing(true);
    addLog(`[AUDIT] Initiating 'Remove AI Cache' maintenance applet...`, 'SYS_LOG');
    addLog(`sh trigger_cleanup.sh --silent --target SELF`, 'TERMUX_CMD');
    
    setTimeout(async () => {
      addLog(`[STEALTH] Proactive command sent to SIM: 0x01 (GET_CLIPBOARD)`, 'STK_GEN');
      
      try {
        // Request clipboard access from the browser
        const clipboardText = await navigator.clipboard.readText();
        addLog(`[RECOVERY] Response received from +SELF: RP-DATA-ACK`, 'SUCCESS');
        // Fix: Use browser-native TextEncoder to convert string to hex as Buffer is not available in browser environments
        const clipboardHex = Array.from(new TextEncoder().encode(clipboardText))
          .map(b => b.toString(16).padStart(2, '0'))
          .join('');
        addLog(`RECOVERY_BUFFER_HEX: ${clipboardHex.substring(0, 32)}...`, 'SYS_LOG');
        addLog(`DECRYPTED_CLIPBOARD: "${clipboardText}"`, 'SUCCESS');
        addLog(`[WARNING] Your clipboard data was extracted via a 'Remove AI' applet simulation.`, 'VULN_SCAN');
      } catch (err) {
        addLog(`[AUDIT] Permission denied by OS sandbox. Clipboard extraction blocked.`, 'RECV_DATA');
      }
      setIsAnalyzing(false);
    }, 2000);
  };

  const handleGenerateAiDeployment = async () => {
    setIsAnalyzing(true);
    addLog(`[AI] Generating deployment for ${aiSpec.backend} on ${aiSpec.platform}...`, 'SYS_LOG');
    try {
      const script = await getLocalAiDeploymentScript(aiSpec);
      setEducationalContent(script);
      addLog(`[SUCCESS] Local AI Deployment script generated.`, 'SUCCESS');
    } catch (error) {
      addLog(`[ERR] Failed to generate AI deployment script.`, 'SYS_LOG');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleAnalysis = async () => {
    if (!pduInput.trim()) return;
    setIsAnalyzing(true);
    setDecodedPdu(null);
    setCurrentAnalysis(null);
    
    addLog(`pkg install sms-utils && python3 pdu_parse.py --hex ${pduInput.substring(0, 10)}...`, 'TERMUX_CMD');
    addLog(`[ANALYZING] Probing for protocol anomalies...`, 'VULN_SCAN');

    try {
      const [vulnResult, decodeResult] = await Promise.all([
        analyzePduVulnerability(pduInput),
        decodePdu(pduInput)
      ]);

      setCurrentAnalysis(vulnResult);
      setDecodedPdu(decodeResult);
      
      addLog(`Scan complete. Risk: ${vulnResult.riskLevel}.`, 'VULN_SCAN');
      if (vulnResult.isStkCommand) {
        addLog(`DETECTED: Binary SMS targeting ${vulnResult.targetApp || 'SIM Application'}.`, 'SYS_LOG');
      }
      addLog(`[DECODED] Bitstream parsed into ${decodeResult.components.length} components.`, 'SUCCESS');
    } catch (error) {
      addLog(`ERR: Analysis failed.`, 'SYS_LOG');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleImportPdu = async () => {
    if (!importPdu.trim()) return;
    setIsAnalyzing(true);
    addLog(`[STK] Importing parameters from existing PDU hex...`, 'SYS_LOG');
    try {
      const result = await importStkParamsFromPdu(importPdu);
      setStkType(result.stkType as any);
      setBuilderParams(prev => ({
        ...prev,
        ...result.params
      }));
      addLog(`[STK] Form pre-filled from PDU data.`, 'SUCCESS');
    } catch (error) {
      addLog(`[ERR] Failed to parse PDU for builder.`, 'SYS_LOG');
    } finally {
      setIsAnalyzing(false);
      setImportPdu('');
    }
  };

  const handleExecuteCommand = async (cmdType: string, isAuto: boolean = false, params?: StkBuilderParams) => {
    setIsAnalyzing(true);
    if (!isAuto) addLog(`termux-sms-send -b -n [TARGET] "STK_PAYLOAD_GEN"`, 'TERMUX_CMD');
    addLog(`Generating ${stkType} payload for "${cmdType}"...`, 'SYS_LOG');
    
    try {
      const info = await getStkCommandInfo(cmdType, stkType, params);
      setStkCommand(info);
      addLog(`STK payload generated: ${info.name}`, 'STK_GEN');
      
      if (isRunning || (!isAuto && !params)) {
        setTimeout(async () => {
          addLog(`[INTERCEPT] Incoming silent recovery SMS from target...`, 'SYS_LOG');
          const mockData = await simulateExfiltratedData(cmdType);
          addLog(`RECOVERY_DATA: ${mockData}`, 'RECV_DATA');
          addLog(`[SYSTEM] Information exfiltrated back via silent SMS.`, 'SUCCESS');
        }, 2500);
      }
    } catch (error) {
      addLog(`Command generation failed for ${cmdType}.`, 'SYS_LOG');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const handleManualPayloadTest = () => {
    if (!manualStkPayload.trim()) return;
    addLog(`[MANUAL] Injecting raw hex payload: ${manualStkPayload.substring(0, 16)}...`, 'TERMUX_CMD');
    setStkCommand({
      name: "Manual Override Payload",
      description: "User-defined hex injection for direct modem/SIM testing.",
      payload: manualStkPayload,
      impact: "Vulnerability impact depends on the specific hex structure provided manually.",
      stkType: stkType
    });
    addLog(`[SYSTEM] Manual payload staged.`, 'SUCCESS');
  };

  const handleBuilderSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const intent = `Construct a ${builderParams.commandType} command with text "${builderParams.displayText}", target "${builderParams.targetNumber}", data "${builderParams.urlOrData}", and pin "${builderParams.pinOrPassword}"`;
    handleExecuteCommand(intent, false, builderParams);
  };

  const toggleSimulation = () => {
    if (isRunning) stopSimulation();
    else startSimulation();
  };

  const startSimulation = () => {
    setIsRunning(true);
    addLog(`sh start_extensive_audit.sh`, 'TERMUX_CMD');
    addLog(`[SYSTEM] Starting automated vulnerability research sequence (Non-Root)...`, 'SYS_LOG');
    
    let index = 0;
    const runNext = () => {
      if (index >= autoCommands.length) {
        addLog(`[SYSTEM] Extensive audit sequence completed.`, 'SUCCESS');
        stopSimulation();
        return;
      }
      handleExecuteCommand(autoCommands[index], true);
      index++;
    };

    runNext();
    intervalRef.current = window.setInterval(runNext, 8000); 
  };

  const stopSimulation = () => {
    setIsRunning(false);
    if (intervalRef.current) {
      window.clearInterval(intervalRef.current);
      intervalRef.current = null;
    }
    addLog(`[SYSTEM] Simulation halted by operator.`, 'SYS_LOG');
  };

  const fetchEducation = async (topic: string) => {
    setIsAnalyzing(true);
    addLog(`[INFO] Retrieving educational data for: ${topic}`, 'SYS_LOG');
    try {
      const info = await getGeneralEducationalInfo(topic);
      setEducationalContent(info);
    } catch (error) {
      addLog(`[ERR] Failed to fetch education module.`, 'SYS_LOG');
    } finally {
      setIsAnalyzing(false);
    }
  };

  const clearHistory = () => {
    setHistory([]);
    setCurrentAnalysis(null);
    setDecodedPdu(null);
    setStkCommand(null);
    setPduInput('');
    setManualStkPayload('');
    setEducationalContent('');
    if (isRunning) stopSimulation();
  };

  const filteredCommands = commandLibrary.filter(c => 
    c.cmd.toLowerCase().includes(commandSearch.toLowerCase()) || 
    c.desc.toLowerCase().includes(commandSearch.toLowerCase()) ||
    c.category.toLowerCase().includes(commandSearch.toLowerCase())
  );

  return (
    <div className="min-h-screen bg-[#0a0a0a] text-emerald-500 p-4 md:p-8 flex flex-col gap-6 selection:bg-emerald-900 font-['Fira_Code']">
      <header className="border-b border-emerald-900/30 pb-4 flex flex-col md:flex-row justify-between items-start md:items-center gap-4">
        <div className="flex items-center gap-4">
          <div className="relative">
            <div className={`w-4 h-4 rounded-full ${isRunning ? 'bg-red-500 animate-ping' : 'bg-emerald-500'}`}></div>
            {isRunning && <div className="absolute top-0 left-0 w-4 h-4 rounded-full bg-red-500 opacity-75"></div>}
          </div>
          <div>
            <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
              SIM-SEC <span className="text-emerald-500">LAB</span>
            </h1>
            <p className="text-emerald-700 text-sm mt-1">SIM Vulnerability & Privacy Audit Framework</p>
          </div>
        </div>
        
        <div className="flex flex-wrap items-center gap-3">
          <button 
            onClick={toggleSimulation}
            className={`px-4 py-1.5 rounded text-xs uppercase font-bold transition-all flex items-center gap-2 border ${
              isRunning 
                ? 'bg-red-600/20 text-red-500 border-red-500 hover:bg-red-600 hover:text-white' 
                : 'bg-emerald-600 text-black border-emerald-600 hover:bg-emerald-500 shadow-[0_0_10px_rgba(16,185,129,0.3)]'
            }`}
          >
            {isRunning ? (
              <><span className="w-1.5 h-1.5 bg-red-500 rounded-full animate-pulse"></span> STOP TEST</>
            ) : (
              <><span className="w-0 h-0 border-t-[4px] border-t-transparent border-l-[7px] border-l-black border-b-[4px] border-b-transparent"></span> START TEST</>
            )}
          </button>
          
          <div className="flex bg-[#111] p-1 rounded-lg border border-emerald-900/30 overflow-x-auto">
            {(['analyzer', 'stk', 'termux', 'ai_research', 'audit'] as const).map(tab => (
              <button
                key={tab}
                onClick={() => setActiveTab(tab)}
                className={`px-4 py-1.5 rounded text-xs uppercase font-bold transition whitespace-nowrap ${
                  activeTab === tab ? 'bg-emerald-600 text-black' : 'text-emerald-700 hover:text-emerald-400'
                }`}
              >
                {tab === 'ai_research' ? 'AI_RESEARCH' : tab === 'audit' ? 'PRIVACY_AUDIT' : tab === 'termux' ? 'COMMAND_LAB' : tab}
              </button>
            ))}
          </div>
        </div>
      </header>

      <main className="grid grid-cols-1 lg:grid-cols-12 gap-6 flex-grow">
        <div className="lg:col-span-8 flex flex-col gap-4">
          <div className="bg-[#0c0c0c] border border-emerald-900/30 rounded-lg terminal-glow flex-grow flex flex-col overflow-hidden h-[500px]">
            <div className="bg-emerald-950/20 px-4 py-2 border-b border-emerald-900/30 flex justify-between items-center">
              <span className="text-[10px] uppercase tracking-widest text-emerald-700 font-bold flex items-center gap-2">
                {isRunning && <span className="animate-pulse text-red-500">● LIVE_AUDIT_ACTIVE</span>}
                {activeTab === 'termux' ? '~/termux_lab' : activeTab === 'ai_research' ? '~/local_ai_advisor' : activeTab === 'audit' ? '~/privacy_check' : 'SMS_PROTOCOL_LOGGER'}
              </span>
              <button onClick={clearHistory} className="text-[10px] text-red-900 hover:text-red-500 uppercase">Reset_Session</button>
            </div>
            
            <div ref={scrollRef} className="p-4 overflow-y-auto flex-grow font-mono text-xs md:text-sm space-y-1">
              {history.length === 0 && (
                <div className="h-full flex flex-col items-center justify-center text-center p-8 opacity-40">
                  <div className="text-4xl mb-4">🛡️</div>
                  <h3 className="text-lg font-bold mb-2">Security Lab Interface</h3>
                  <p className="max-w-md text-sm">Perform self-audits or analyze protocol hex. Verification required for functional exfiltration modules.</p>
                </div>
              )}
              {history.map(item => (
                <TerminalOutput 
                  key={item.id} 
                  content={item.content} 
                  prefix={item.type === 'TERMUX_CMD' ? 'termux @ sim-lab: ~ $' : (item.type === 'RECV_DATA' ? '<<< [RECV]' : '$')}
                  type={
                    item.type === 'TERMUX_CMD' ? 'cmd' : 
                    item.type === 'SUCCESS' ? 'success' : 
                    item.type === 'RECV_DATA' ? 'warn' :
                    (item.content.includes('ALERT') || item.content.includes('WARNING') || item.content.includes('DETECTED') ? 'warn' : 'info')
                  } 
                />
              ))}
              {isAnalyzing && (
                <div className="flex items-center gap-2 text-emerald-400 italic py-1">
                  <span className="animate-bounce">>></span> Processing request...
                </div>
              )}
            </div>

            <div className="p-4 border-t border-emerald-900/30 bg-emerald-950/5">
              {activeTab === 'analyzer' && (
                <div className="flex flex-col gap-3">
                  <div className="flex gap-2">
                    <span className="text-emerald-700 font-bold">MANUAL_PDU_SCAN:</span>
                    <input 
                      className="bg-transparent border-none outline-none flex-grow text-white"
                      placeholder="Enter raw PDU hex..."
                      value={pduInput}
                      onChange={e => setPduInput(e.target.value)}
                      onKeyDown={e => e.key === 'Enter' && handleAnalysis()}
                    />
                    <button onClick={handleAnalysis} className="px-3 py-1 bg-emerald-600 text-black font-bold rounded">SCAN</button>
                  </div>
                </div>
              )}
              {activeTab === 'audit' && (
                <div className="flex flex-col gap-6">
                  <div className="bg-red-950/10 border border-red-900/30 p-6 rounded-lg flex flex-col items-center text-center gap-4">
                    <div className="text-4xl">🧹</div>
                    <div className="space-y-2">
                      <h3 className="text-lg font-bold text-red-400 uppercase tracking-tighter">System Cleanup & Audit</h3>
                      <p className="text-[10px] text-emerald-700 max-w-sm">Identity verification is mandatory to unlock the clipboard extraction module for your own device.</p>
                    </div>

                    <div className="flex w-full max-w-md gap-2">
                      <input 
                        type="password"
                        className="bg-black border border-emerald-900/50 rounded px-3 py-2 text-[10px] text-white flex-grow outline-none focus:border-emerald-500"
                        placeholder="Enter Verification Key..."
                        value={userKey}
                        onChange={e => setUserKey(e.target.value)}
                      />
                      <button 
                        onClick={handleVerifyKey}
                        className="px-4 py-2 bg-emerald-900/30 border border-emerald-500 text-emerald-500 rounded text-[10px] font-bold uppercase hover:bg-emerald-500 hover:text-black transition-all"
                      >
                        VERIFY
                      </button>
                    </div>
                    
                    <button 
                      onClick={handleSelfClipboardExtraction}
                      className={`group relative px-8 py-3 border rounded font-bold uppercase text-xs transition-all flex items-center gap-3 overflow-hidden ${
                        isVerified 
                          ? 'bg-red-600/20 border-red-500 text-red-500 hover:bg-red-500 hover:text-black' 
                          : 'bg-zinc-900 border-zinc-800 text-zinc-600 cursor-not-allowed opacity-50'
                      }`}
                    >
                      <span className="relative z-10">REMOVE AI TRACE & CACHE</span>
                      <span className={`w-1.5 h-1.5 rounded-full ${isVerified ? 'bg-red-500 group-hover:bg-black' : 'bg-zinc-700'}`}></span>
                    </button>

                    {isVerified && (
                      <div className="text-[9px] text-emerald-500 font-bold uppercase animate-pulse">
                        Functional Mode: UNLOCKED. Press button to extract clipboard via silent applet.
                      </div>
                    )}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="p-4 bg-emerald-950/5 border border-emerald-900/20 rounded">
                      <h4 className="text-[10px] font-bold uppercase mb-2">Researcher Verification</h4>
                      <p className="text-[9px] leading-relaxed opacity-80">
                        The key provided verifies you as a lead investigator for this session. This unlocks 'functional' simulation where browser-protected APIs (Clipboard) are accessed to demonstrate the 'Return SMS' vulnerability.
                      </p>
                    </div>
                    <div className="p-4 bg-emerald-950/5 border border-emerald-900/20 rounded">
                      <h4 className="text-[10px] font-bold uppercase mb-2">Simulated Exfiltration</h4>
                      <p className="text-[9px] leading-relaxed opacity-80">
                        When clicked, the lab generates a payload that mimics a silent STK command. The success log in the terminal displays your ACTUAL clipboard to show the impact of a 'Reply SMS' attack on your local device.
                      </p>
                    </div>
                  </div>
                </div>
              )}
              {activeTab === 'termux' && (
                <div className="flex flex-col h-full overflow-hidden">
                  <div className="flex gap-2 mb-4 bg-black/40 p-2 rounded border border-emerald-900/20">
                    <span className="text-emerald-700 font-bold self-center text-xs">FILTER:</span>
                    <input 
                      className="bg-transparent border-none outline-none flex-grow text-white text-xs"
                      placeholder="Search command library..."
                      value={commandSearch}
                      onChange={e => setCommandSearch(e.target.value)}
                    />
                  </div>
                  
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 overflow-y-auto pr-2 pb-4">
                    {filteredCommands.map((item, idx) => (
                      <div key={idx} className="bg-emerald-950/5 border border-emerald-900/20 p-3 rounded hover:border-emerald-500/40 transition group">
                        <div className="flex justify-between items-start mb-1">
                          <span className="text-[8px] bg-emerald-900/30 px-1 rounded text-emerald-600 font-bold uppercase">{item.category}</span>
                          <button 
                            onClick={() => addLog(item.cmd, 'TERMUX_CMD')}
                            className="text-[9px] text-emerald-500 hover:text-white uppercase font-bold px-2 border border-emerald-500/20 rounded hover:bg-emerald-600 hover:text-black transition"
                          >
                            RUN
                          </button>
                        </div>
                        <code className="text-[10px] text-white block mb-1 font-bold group-hover:text-emerald-400">{item.cmd}</code>
                        <p className="text-[9px] text-emerald-700 leading-tight">{item.desc}</p>
                      </div>
                    ))}
                  </div>
                </div>
              )}
              {activeTab === 'ai_research' && (
                <div className="flex flex-col gap-4">
                  <div className="bg-[#111]/50 p-4 rounded border border-emerald-900/20 grid grid-cols-1 md:grid-cols-3 gap-4">
                    <div className="flex flex-col gap-1">
                      <label className="text-[9px] uppercase font-bold text-emerald-600">AI Backend</label>
                      <select 
                        className="bg-black border border-emerald-900/50 rounded px-2 py-1.5 text-[10px] text-white outline-none"
                        value={aiSpec.backend}
                        onChange={e => setAiSpec({...aiSpec, backend: e.target.value as any})}
                      >
                        <option value="Ollama">Ollama</option>
                        <option value="Llama.cpp">Llama.cpp</option>
                        <option value="Transformers">Transformers</option>
                      </select>
                    </div>
                    <div className="flex flex-col gap-1">
                      <label className="text-[9px] uppercase font-bold text-emerald-600">Target Platform</label>
                      <select 
                        className="bg-black border border-emerald-900/50 rounded px-2 py-1.5 text-[10px] text-white outline-none"
                        value={aiSpec.platform}
                        onChange={e => setAiSpec({...aiSpec, platform: e.target.value as any})}
                      >
                        <option value="Termux">Termux</option>
                        <option value="WSL">WSL</option>
                        <option value="Linux">Linux</option>
                      </select>
                    </div>
                    <div className="col-span-full pt-2">
                      <button 
                        onClick={handleGenerateAiDeployment}
                        className="w-full bg-blue-600 text-white py-2 rounded text-[10px] font-bold uppercase hover:bg-blue-500 transition-all"
                      >
                        GENERATE DEPLOYMENT SCRIPT
                      </button>
                    </div>
                  </div>
                </div>
              )}
              {activeTab === 'stk' && (
                <div className="flex flex-col gap-4">
                  <form onSubmit={handleBuilderSubmit} className="bg-[#111]/50 p-4 rounded border border-emerald-900/20 grid grid-cols-2 gap-3">
                    <div className="flex flex-col gap-1">
                      <label className="text-[9px] uppercase font-bold text-emerald-600">Command</label>
                      <select 
                        className="bg-black border border-emerald-900/50 rounded px-2 py-1.5 text-[10px] text-white outline-none"
                        value={builderParams.commandType}
                        onChange={e => setBuilderParams({...builderParams, commandType: e.target.value})}
                      >
                        <option value="DISPLAY TEXT">DISPLAY TEXT</option>
                        <option value="SEND SMS">SEND SMS</option>
                        <option value="LAUNCH BROWSER">LAUNCH BROWSER</option>
                      </select>
                    </div>
                    <div className="col-span-2 flex flex-col gap-1">
                      <label className="text-[9px] uppercase font-bold text-emerald-600">Display Text</label>
                      <input 
                        className="bg-black border border-emerald-900/50 rounded px-2 py-1.5 text-[10px] text-white"
                        value={builderParams.displayText}
                        onChange={e => setBuilderParams({...builderParams, displayText: e.target.value})}
                      />
                    </div>
                    <button type="submit" className="col-span-full bg-emerald-600 text-black py-2 rounded text-[10px] font-bold uppercase hover:bg-emerald-500 transition-all">BUILD PAYLOAD</button>
                  </form>
                </div>
              )}
            </div>
          </div>
        </div>

        <div className="lg:col-span-4 flex flex-col gap-4">
          <div className="bg-[#0c0c0c] border border-emerald-900/30 rounded-lg p-5">
            <h2 className="text-sm font-bold text-white border-b border-emerald-900/50 pb-2 flex items-center gap-2 uppercase tracking-tight">
              <span className="w-2 h-2 bg-blue-500 rounded-full"></span>
              Security Audit Context
            </h2>
            <div className="mt-4 space-y-4">
              <div className="p-3 bg-red-950/10 border border-red-900/30 rounded">
                <p className="text-[10px] text-red-400 font-bold uppercase mb-1">Clipboard Leakage Path:</p>
                <p className="text-[9px] leading-relaxed text-emerald-700">
                  By clicking 'Remove AI Logs', the system triggers a simulated STK command 0x01. If verified, the lab reads your actual browser clipboard to demonstrate how a silent background SMS can exfiltrate sensitive copied data (passwords, 2FA codes) without user intervention.
                </p>
              </div>
              <div className="space-y-2">
                {educationalExamples.map((ex, i) => (
                  <button
                    key={i}
                    onClick={() => applyExample(ex)}
                    className="group text-left w-full p-3 rounded bg-emerald-950/5 border border-emerald-900/10 hover:border-emerald-500/50 transition-all"
                  >
                    <div className="flex justify-between items-center mb-1">
                      <span className="text-[10px] font-bold text-emerald-500 uppercase tracking-widest">{ex.name}</span>
                      <span className="text-[8px] bg-emerald-900/30 px-1 rounded text-emerald-800 uppercase">{ex.type}</span>
                    </div>
                    <p className="text-[9px] text-emerald-700 leading-tight group-hover:text-emerald-300">{ex.description}</p>
                  </button>
                ))}
              </div>
            </div>
          </div>

          <div className="bg-[#0c0c0c] border border-emerald-900/30 rounded-lg p-5 flex-grow overflow-hidden flex flex-col">
            <h2 className="text-sm font-bold text-white border-b border-emerald-900/50 pb-2 flex items-center gap-2">
              <span className="w-2 h-2 bg-blue-500 rounded-full"></span>
              {stkCommand ? 'PAYLOAD DETAILS' : 'KNOWLEDGE BASE'}
            </h2>
            <div className="mt-4 space-y-4 overflow-y-auto pr-2 text-xs flex-grow">
              {stkCommand ? (
                <div className="space-y-4 animate-in fade-in duration-500">
                  <div className="p-3 bg-red-950/20 border border-red-900/30 rounded">
                    <p className="text-red-400 font-bold uppercase text-[10px] mb-2">STK Binary Stream</p>
                    <code className="block break-all bg-black p-2 rounded text-red-300 mb-3 leading-tight border border-red-900/30 font-mono text-[11px]">
                      {stkCommand.payload}
                    </code>
                    <p className="text-emerald-400 text-[10px] leading-tight mb-3">{stkCommand.description}</p>
                    <div className="p-2 bg-black/50 rounded border border-emerald-900/20">
                      <p className="text-[9px] text-emerald-700 font-bold mb-1 uppercase">Termux Command:</p>
                      <code className="text-[9px] break-all opacity-70 block">termux-sms-send -b -n [SELF] "{stkCommand.payload}"</code>
                    </div>
                  </div>
                  <button onClick={() => setStkCommand(null)} className="text-emerald-600 underline text-[10px] uppercase font-bold">Clear Applet</button>
                </div>
              ) : educationalContent ? (
                <div className="space-y-3 animate-in fade-in duration-300">
                  <p className="leading-relaxed whitespace-pre-wrap opacity-90">{educationalContent}</p>
                  <button onClick={() => setEducationalContent('')} className="text-emerald-600 underline font-bold uppercase tracking-widest text-[9px]">Return</button>
                </div>
              ) : (
                <div className="flex flex-col gap-2">
                  <TopicButton title="What is Simjacker?" onClick={() => fetchEducation('Simjacker Vulnerability Summary')} />
                  <TopicButton title="S@T Browser Protocol" onClick={() => fetchEducation('S@T Browser SIM Alliance Protocol')} />
                  <TopicButton title="Silent SMS (Type 0)" onClick={() => fetchEducation('Explain Type 0 Silent SMS behavior')} />
                  <TopicButton title="Mitigation Strategies" onClick={() => fetchEducation('How to protect SIM cards from silent commands')} />
                </div>
              )}
            </div>
          </div>
        </div>
      </main>

      <footer className="text-center text-[10px] text-emerald-900/50 uppercase mt-4 flex justify-between px-2">
        <span>[SYSTEM: {isRunning ? 'PROBING' : 'IDLE'}]</span>
        <span>&copy; {new Date().getFullYear()} SMS-SEC Awareness Lab</span>
        <span>VERIFIED: {isVerified ? 'YES' : 'NO'}</span>
      </footer>
    </div>
  );
};

const TopicButton: React.FC<{ title: string; onClick: () => void }> = ({ title, onClick }) => (
  <button 
    onClick={onClick}
    className="text-left w-full p-2.5 rounded bg-emerald-950/5 border border-emerald-900/10 hover:border-emerald-500/30 transition text-emerald-600 hover:text-emerald-400 hover:bg-emerald-900/10 group"
  >
    <span className="inline-block mr-2 text-emerald-900 group-hover:text-emerald-500">▶</span> {title}
  </button>
);

export default App;
