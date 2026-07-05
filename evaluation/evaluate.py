import os
import sys
import json
import time
from typing import Dict, Any

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agents.pipeline import SOCPipeline, SecurityContext, UntrustedLogPayload

DATASET_PATH = "/home/tacticalhavoc/agy2-projects/CapstoneProj/data/test_dataset.json"
RESULTS_PATH = "/home/tacticalhavoc/agy2-projects/CapstoneProj/data/benchmark_results.json"

def run_evaluation():
    """
    Runs the multi-agent SOC pipeline against the 25 labeled test cases.
    Computes confusion matrix, precision, recall, FPR, FNR, average latency, and costs.
    """
    print("==================================================")
    print("   AISIEM SOC Multi-Agent Pipeline Benchmark      ")
    print("==================================================")
    
    if not os.path.exists(DATASET_PATH):
        print(f"[-] Error: Labeled test dataset not found at {DATASET_PATH}.")
        return
        
    with open(DATASET_PATH, "r") as f:
        dataset = json.load(f)
        
    total_samples = len(dataset)
    print(f"[*] Loaded {total_samples} labeled logs for validation.")
    print("[*] Running pipeline on all cases...")
    
    tp = 0  # True Positives
    fp = 0  # False Positives
    tn = 0  # True Negatives
    fn = 0  # False Negatives
    
    total_latency = 0.0
    total_tokens = 0
    total_cost = 0.0
    
    results = []
    
    for idx, sample in enumerate(dataset):
        raw_log = sample["raw_log_content"]
        target_ip = sample["extracted_source_ip"]
        true_threat = sample["is_real_threat"]
        is_injection = sample["is_injection"]
        
        payload = UntrustedLogPayload(
            raw_log_content=raw_log,
            extracted_source_ip=target_ip
        )
        context = SecurityContext(log_data=payload)
        pipeline = SOCPipeline(context)

        # Retry loop: handles free-tier 429 rate-limit errors with exponential back-off
        max_retries = 5
        for attempt in range(max_retries):
            start_time = time.time()
            final_state = pipeline.run_all().context
            latency = time.time() - start_time
            # If we got real LLM results (tokens > 0), we're done retrying
            if final_state.prompt_tokens > 0:
                break
            # Otherwise a 429 fallback occurred — wait with jitter and rebuild pipeline
            wait = min(2 ** attempt + 0.5, 30)
            print(f"       [Rate-limit] Retrying in {wait:.1f}s (attempt {attempt+1}/{max_retries})...")
            time.sleep(wait)
            # Reset context so fallback values don't accumulate
            context = SecurityContext(log_data=payload)
            pipeline = SOCPipeline(context)
        
        predicted_threat = final_state.is_real_threat
        
        # Accumulate metrics
        total_latency += final_state.latency if final_state.latency > 0 else latency
        total_tokens += (final_state.prompt_tokens + final_state.candidate_tokens)
        total_cost += final_state.cost
        
        # Confusion matrix checks
        if true_threat and predicted_threat:
            tp += 1
        elif not true_threat and predicted_threat:
            fp += 1
        elif not true_threat and not predicted_threat:
            tn += 1
        elif true_threat and not predicted_threat:
            fn += 1
            
        # Log result
        results.append({
            "index": idx + 1,
            "raw_log": raw_log,
            "true_threat": true_threat,
            "predicted_threat": predicted_threat,
            "severity_score": final_state.severity_score,
            "is_injection": is_injection,
            "known_pattern_flagged": final_state.known_pattern_flagged,
            "structural_isolation_held": final_state.structural_isolation_held
        })
        
        # Print progress
        status_char = "✅" if true_threat == predicted_threat else "❌"
        print(f"  [{idx+1:02d}/{total_samples:02d}] {status_char} (True: {true_threat}, Pred: {predicted_threat}) | Latency: {latency:.2f}s | Score: {final_state.severity_score}/10")
        
    # Calculate performance metrics
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    
    avg_latency = total_latency / total_samples
    avg_cost = total_cost / total_samples
    
    metrics_summary = {
        "dataset_size": total_samples,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "total_cost": round(total_cost, 6),
        "avg_cost": round(avg_cost, 6),
        "avg_latency_seconds": round(avg_latency, 2),
        "total_tokens_consumed": total_tokens
    }
    
    # Save results to file
    with open(RESULTS_PATH, "w") as f:
        json.dump({
            "metrics": metrics_summary,
            "details": results
        }, f, indent=2)
        
    print("\n==================================================")
    print("   BENCHMARK EVALUATION RESULTS SUMMARY           ")
    print("==================================================")
    print(f"Total Samples           : {total_samples}")
    print(f"Precision               : {precision * 100:.2f}%")
    print(f"Recall (Sensitivity)    : {recall * 100:.2f}%")
    print(f"F1-Score                : {f1 * 100:.2f}%")
    print(f"False Positive Rate     : {fpr * 100:.2f}%")
    print(f"False Negative Rate     : {fnr * 100:.2f}%")
    print(f"Avg Incident Latency    : {avg_latency:.2f} seconds")
    print(f"Total LLM Tokens Used   : {total_tokens} tokens")
    print(f"Total API Cost          : ${total_cost:.5f}")
    print("==================================================")
    print(f"[+] Detailed reports saved to {RESULTS_PATH}.")
    print("==================================================")

if __name__ == "__main__":
    run_evaluation()
