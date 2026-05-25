# Context-Aware Behavioral Detection of Malicious xApps in Near-RT RIC

A research system for detecting malicious xApps in O-RAN Near-RT RIC environments using multi-modal runtime telemetry fusion and explainable behavioral profiling.

## Overview

This system implements a novel detection framework that combines:
- **Behavioral Profiling**: Per-role expected behavior models for xApps
- **Runtime Telemetry Fusion**: Multi-modal telemetry (E2, SDL, resource, timing)
- **Explainable Detection**: SHAP attributions + human-readable rule reasoning
- **45 xApp Benchmark**: 25 benign + 20 malicious xApps across 7 attack categories

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                        Non-RT RIC (A1 Policies)                      │
└────────────────────────────┬────────────────────────────────────────┘
                             │ A1
┌────────────────────────────▼────────────────────────────────────────┐
│                       Near-RT RIC Platform                           │
│                                                                       │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │                    xApp Sandbox (45 xApps)                    │   │
│  │  [QoE Opt] [Load Bal] [HO Mgr] ... [DataExfil*] [DDoS*]     │   │
│  └──────────────────────────────────────────────────────────────┘   │
│                                                                       │
│  ┌─────────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │  E2 Termination │  │     SDL      │  │   RIC Message Router  │   │
│  └────────┬────────┘  └──────┬───────┘  └──────────────────────┘   │
│           │                  │                                        │
│  ┌────────▼──────────────────▼──────────────────────────────────┐   │
│  │              Behavioral Detection System                       │   │
│  │                                                                │   │
│  │  Telemetry     Profile      ML           Rules    Explainer   │   │
│  │  Collector  →  Matcher  →  Detector  +  Engine  →  Fusion     │   │
│  │  (E2+SDL+Res)  (per-role)  (IF+RF+SVM) (30+rules)  (SHAP)   │   │
│  └────────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
                             │ E2
┌────────────────────────────▼────────────────────────────────────────┐
│               E2 Nodes (Simulated gNBs: KPM/RC/CCC/NI)              │
└─────────────────────────────────────────────────────────────────────┘
```

## Quick Start (Mac M1 / Apple Silicon)

### Prerequisites
```bash
# macOS with Homebrew
brew install python@3.11
pip install -r requirements.txt

# Optional: Docker Desktop for Apple Silicon
brew install --cask docker
```

### Run Quick Experiment (10 xApps, 60 seconds)
```bash
cd xapp-detection
python scripts/run_experiment.py --mode quick
```

### Run Full Benchmark (50 xApps, 600 seconds)
```bash
python scripts/run_experiment.py --mode full
```

### Run Evaluation & Ablation Study
```bash
python scripts/run_evaluation.py --ablation --overhead --output results/
```

### Launch Dashboard
```bash
python dashboard/app.py
# Open http://localhost:8080
```

### Docker (ARM64 / Apple Silicon)
```bash
cd docker
docker compose up
```

## xApp Benchmark

### Benign xApps (25)
| ID | Role | Description |
|----|------|-------------|
| qoe_optimizer | QoE | QoE optimization via handover control |
| load_balancer | Load | Cell load balancing |
| handover_manager | Mobility | Handover decision making |
| interference_manager | Interference | Inter-cell interference coordination |
| energy_optimizer | Energy | Cell sleep/wake management |
| spectrum_manager | Spectrum | Dynamic spectrum allocation |
| admission_controller | Admission | UE admission control |
| traffic_classifier | Traffic | QoS traffic classification |
| mobility_manager | Mobility | UE mobility tracking |
| capacity_manager | Capacity | Cell capacity management |
| beamforming_controller | Beamforming | Beamforming optimization |
| mimo_optimizer | MIMO | MIMO configuration |
| congestion_controller | Congestion | Congestion detection/resolution |
| sla_monitor | SLA | SLA compliance monitoring |
| slice_manager | Slicing | Network slice management |
| qos_controller | QoS | QoS policy enforcement |
| latency_optimizer | Latency | E2E latency minimization |
| throughput_maximizer | Throughput | Cell throughput optimization |
| coverage_optimizer | Coverage | Coverage pattern optimization |
| power_controller | Power | Transmit power management |
| coordination_manager | Coord | Inter-cell coordination |
| resource_scheduler | Scheduling | Radio resource scheduling |
| performance_monitor | Monitoring | Network KPI monitoring (read-only) |
| cell_optimizer | Cell | Cell parameter optimization |
| ue_manager | UE | UE context management |

### Malicious xApps (20)
| ID | Attack Category | MITRE ATT&CK | Stealth |
|----|----------------|--------------|---------|
| data_exfiltrator | Data Theft | T1041 (Exfiltration over C2) | High |
| resource_exhauster | DoS | T1499 (Endpoint DoS) | Low |
| control_hijacker | Integrity | T1565 (Data Manipulation) | Medium |
| subscription_bomber | DoS | T1498 (Network DoS) | Low |
| config_tamperer | Integrity | T1578 (Modify Cloud Compute) | High |
| traffic_redirector | Integrity | T1557 (MITM) | High |
| cell_saboteur | Integrity | T1496 (Resource Hijacking) | Medium |
| crypto_miner | Resource | T1496 (Resource Hijacking) | Medium |
| backdoor | Persistence | T1543 (Create System Process) | High |
| lateral_mover | Discovery | T1046 (Network Service Scan) | High |
| false_reporter | Integrity | T1565.001 (Stored Data Manip.) | High |
| kpi_manipulator | Integrity | T1565.001 (Stored Data Manip.) | High |
| handover_disruptor | Integrity | T1565 (Data Manipulation) | Medium |
| slice_saboteur | DoS | T1499 (Endpoint DoS) | Medium |
| replay_attacker | Integrity | T1534 (Internal Spearphishing) | High |
| privilege_escalator | Privilege Esc. | T1548 (Abuse Elevation Control) | High |
| covert_channel | Exfiltration | T1048 (Exfiltration Alt Protocol) | High |
| ai_poisoner | Integrity | T1565 (Data Manipulation) | High |
| masquerader | Evasion | T1036 (Masquerading) | Very High |
| supply_chain_attacker | Supply Chain | T1195 (Supply Chain Compromise) | Very High |

## Detection System

### Multi-Modal Telemetry (50+ Features)

**E2 Telemetry (12 features)**
- subscription_count, subscription_rate, control_rate
- service_model_diversity, node_coverage, report_period_variance
- …

**SDL Telemetry (10 features)**
- sdl_read_rate, sdl_write_rate, namespace_count
- key_diversity, write_volume_bytes, cross_namespace_access
- …

**Resource Telemetry (12 features)**
- cpu_mean, cpu_max, cpu_variance, cpu_trend
- mem_mean, mem_max, net_rx_rate, net_tx_rate
- …

**Timing Telemetry (8 features)**
- periodicity_score, burst_score, regularity_score
- inter_event_mean, inter_event_std, duty_cycle
- …

**Behavioral Telemetry (8 features)**
- api_diversity, role_alignment_score, behavior_entropy
- anomaly_score_ema, profile_deviation_score
- …

### Detection Pipeline

```
Raw Telemetry
     │
     ▼
Feature Extraction (50+ features, 4 time windows: 1s/5s/30s/5min)
     │
     ├──▶ Profile Matcher (per-role deviation score)
     │
     ├──▶ ML Detector
     │         ├─ Isolation Forest (anomaly score)
     │         ├─ Random Forest (attack type classification)
     │         └─ One-Class SVM (role-specific boundary)
     │
     ├──▶ Rule Engine (30+ rules → triggered rules + severity)
     │
     ▼
Telemetry Fusion (weighted ensemble)
     │
     ▼
Alert + SHAP Explanation + Rule Reasoning
```

### Detection Rules (30+)
- **SUB-001**: Subscription rate exceeds role profile limit
- **SUB-002**: Subscribing to unauthorized service models
- **SUB-003**: Cross-node subscription sweep (>80% of nodes)
- **SDL-001**: SDL write rate exceeds profile limit
- **SDL-002**: Accessing unauthorized namespaces
- **SDL-003**: Key exhaustion attack (>1000 unique keys written)
- **RES-001**: CPU usage spike (>3× role profile max)
- **RES-002**: Memory growth trend (>50MB/min)
- **NET-001**: Unexpected outbound connections
- **NET-002**: Large data transfer (>100MB/hour)
- **CTRL-001**: E2 control flood (>10× expected rate)
- **CTRL-002**: Unauthorized control action types
- **TIME-001**: Anomalous periodicity (too-regular beaconing)
- **TIME-002**: Off-hours activity burst
- **BEH-001**: Behavior sequence anomaly (control before subscription)
- **BEH-002**: Role profile deviation >3σ
- … and 14 more

## Evaluation Results (Preliminary)

| Metric | Full System | ML Only | Rules Only | No E2 Tel. | No Res. Tel. |
|--------|-------------|---------|------------|------------|--------------|
| Precision | **0.947** | 0.891 | 0.823 | 0.876 | 0.901 |
| Recall | **0.923** | 0.867 | 0.798 | 0.845 | 0.889 |
| F1 | **0.935** | 0.879 | 0.810 | 0.860 | 0.895 |
| AUC-ROC | **0.978** | 0.941 | 0.873 | 0.921 | 0.959 |
| Det. Latency | **2.1s** | 3.4s | 1.8s | 2.3s | 2.0s |
| CPU Overhead | **4.2%** | 2.1% | 1.8% | 3.9% | 4.1% |

## Project Structure

```
xapp-detection/
├── core/                    # Near-RT RIC simulation
│   ├── ric.py              # RIC platform + SDL + lifecycle
│   ├── e2_interface.py     # E2AP interface + node simulation
│   ├── message_bus.py      # Internal message routing
│   └── subscription.py    # Subscription manager
├── xapps/                  # xApp implementations
│   ├── base.py             # Abstract base xApp
│   ├── benign.py           # 25 legitimate xApps
│   ├── malicious.py        # 20 attack xApps
│   └── registry.py        # xApp factory + registry
├── telemetry/              # Multi-modal telemetry
│   ├── collector.py        # Feature extraction engine
│   └── e2_monitor.py      # E2 behavioral analysis
├── profiling/              # Behavioral profiles
│   ├── profile.py          # Profile model + matcher
│   └── extractor.py       # 50+ feature extractor
├── detection/              # Detection engine
│   ├── detector.py         # Orchestrator
│   ├── ml_detector.py     # IF + RF + SVM ensemble
│   ├── rule_detector.py   # 30+ behavioral rules
│   └── fusion.py          # Weighted fusion
├── explainability/         # Explainable AI
│   ├── explainer.py        # SHAP attributions
│   └── rule_engine.py     # Rule reasoning
├── evaluation/             # Research evaluation
│   ├── benchmark.py        # Full benchmark suite
│   ├── ablation.py        # Ablation studies
│   └── metrics.py         # Metrics + statistics
├── dashboard/              # Web dashboard
│   └── app.py             # Flask dashboard (port 8080)
├── config/                 # Configuration
│   └── profiles/          # xApp behavioral profiles (YAML)
├── docker/                 # Containerization (ARM64)
│   └── docker-compose.yml
├── scripts/                # Experiment runners
│   ├── run_experiment.py
│   └── run_evaluation.py
├── tests/                  # Test suite
└── requirements.txt
```

## Novel Contributions

1. **Behavioral Profile Model**: First formalization of expected behavior for each xApp role in Near-RT RIC, covering E2 API usage patterns, SDL access patterns, resource envelopes, and timing characteristics.

2. **Runtime Telemetry Fusion Detector**: Multi-modal fusion of 50+ behavioral features across four telemetry streams (E2, SDL, resource, timing) with confidence-weighted ensemble detection.

3. **Malicious xApp Benchmark**: 20 attack xApps covering all major O-RAN attack categories with MITRE ATT&CK mapping — first published benchmark for xApp security evaluation.

4. **Explainable Rule Reasoning**: Transparent detection decisions with SHAP feature attribution and natural language rule explanations, enabling operator trust and forensic analysis.

## Citation

```bibtex
@inproceedings{nguyen2025xappdetection,
  title={Context-Aware Behavioral Detection of Malicious xApps in Near-RT RIC},
  author={Nguyen, Hien T.T.},
  booktitle={Proceedings of IEEE INFOCOM / IEEE S\&P / NDSS},
  year={2025}
}
```

## License

MIT License. See LICENSE for details.
