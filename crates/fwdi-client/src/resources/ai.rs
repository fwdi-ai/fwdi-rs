use crate::error::ClientError;
use crate::resources::types::{
    CreateBatchRequest, DelegateAgentRunRequest, EstimateAgentRunRequest,
};
use crate::resources::{encode_path_segment, encode_slash_path};
use crate::{ForwardClient, RequestOptions};
use reqwest::Method;
use reqwest::header::HeaderMap;
use std::time::Duration;

impl ForwardClient {
    // ---- Files (Control Plane: bff.fwdi.ai) ----

    pub async fn list_files(
        &self,
        purpose: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(p) = purpose.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("purpose".to_string(), p.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/files",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_file(&self, file_id: &str) -> Result<serde_json::Value, ClientError> {
        let fid = encode_path_segment(file_id, "file_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/files/{fid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn upload_file(
        &self,
        filename: &str,
        content: Vec<u8>,
        purpose: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let clean_name = filename.trim();
        if clean_name.is_empty() {
            return Err(ClientError::Config(
                "filename must be a non-empty string".to_string(),
            ));
        }
        let (data, _) = self
            .grid_multipart_upload(
                "/v1/files",
                clean_name,
                content,
                &[("purpose", purpose)],
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn download_file(&self, file_id: &str) -> Result<Vec<u8>, ClientError> {
        let fid = encode_path_segment(file_id, "file_id")?;
        let (bytes, _) = self
            .grid_request_bytes(
                Method::GET,
                &format!("/v1/files/{fid}/content"),
                &[],
                &RequestOptions::default(),
            )
            .await?;
        Ok(bytes)
    }

    pub async fn delete_file(&self, file_id: &str) -> Result<serde_json::Value, ClientError> {
        let fid = encode_path_segment(file_id, "file_id")?;
        let (data, _) = self
            .grid_request(
                Method::DELETE,
                &format!("/v1/files/{fid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Batches (Control Plane: bff.fwdi.ai) ----

    pub async fn list_batches(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/batches",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_batch(&self, batch_id: &str) -> Result<serde_json::Value, ClientError> {
        let bid = encode_path_segment(batch_id, "batch_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/batches/{bid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_batch(
        &self,
        req: &CreateBatchRequest,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let body = serde_json::to_value(req)?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/batches", &[], Some(&body), &opts)
            .await?;
        Ok(data)
    }

    pub async fn cancel_batch(&self, batch_id: &str) -> Result<serde_json::Value, ClientError> {
        let bid = encode_path_segment(batch_id, "batch_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/batches/{bid}/cancel"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn wait_for_batch(
        &self,
        batch_id: &str,
        terminal_states: &[&str],
        max_polls: usize,
    ) -> Result<(serde_json::Value, usize), ClientError> {
        let bid = encode_path_segment(batch_id, "batch_id")?;
        let mut polls = 0usize;
        while polls < max_polls {
            polls += 1;
            let (batch, headers): (serde_json::Value, HeaderMap) = self
                .grid_request(
                    Method::GET,
                    &format!("/v1/batches/{bid}"),
                    &[],
                    None,
                    &RequestOptions::default(),
                )
                .await?;
            let status_lc = batch
                .get("status")
                .or_else(|| batch.get("observedState"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if terminal_states
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&status_lc))
            {
                return Ok((batch, polls));
            }
            let poll_sec = headers
                .get("x-poll-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<f64>().ok())
                .unwrap_or(1.0)
                .max(0.0);
            self.sleep_duration(Duration::from_secs_f64(poll_sec)).await;
        }
        Err(ClientError::Timeout(format!(
            "Batch {batch_id} did not reach terminal state after {max_polls} polls"
        )))
    }

    // ---- Agent Factory (api.fwdi.ai `/v1/agent/*` with bff.fwdi.ai `/v1/agents/*` fallback on 404) ----

    async fn agent_request(
        &self,
        method: Method,
        api_path: &str,
        grid_path: &str,
        body: Option<&serde_json::Value>,
        opts: &RequestOptions,
    ) -> Result<serde_json::Value, ClientError> {
        match self
            .api_request(method.clone(), api_path, &[], body, opts)
            .await
        {
            Ok((data, _)) => Ok(data),
            Err(ClientError::Api(api_err)) if api_err.status_code == 404 => {
                match self.grid_request(method, grid_path, &[], body, opts).await {
                    Ok((data, _)) => Ok(data),
                    Err(ClientError::Api(grid_err)) if grid_err.status_code == 404 => {
                        Err(ClientError::Api(api_err))
                    }
                    Err(other) => Err(other),
                }
            }
            Err(other) => Err(other),
        }
    }

    pub async fn get_agent_catalog(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/agents/catalog",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn estimate_agent_run(
        &self,
        req: &EstimateAgentRunRequest,
    ) -> Result<serde_json::Value, ClientError> {
        let body = serde_json::json!({
            "goal": req.goal,
            "tools": req.tools,
            "tier_policy": req.tier_policy.replace('-', "_"),
            "history_length": req.history_length,
        });
        self.agent_request(
            Method::POST,
            "/v1/agent/estimate",
            "/v1/agents/estimate",
            Some(&body),
            &RequestOptions::default(),
        )
        .await
    }

    pub async fn delegate_agent_run(
        &self,
        req: &DelegateAgentRunRequest,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut payload = serde_json::json!({
            "agent_id": req.agent_id,
            "goal": req.goal,
            "tools": req.tools,
            "grounding": req.grounding,
            "latency_class": req.latency_class,
        });
        if let Some(budget_val) = &req.budget {
            let mut merged = budget_val.clone();
            if let Some(max_acu) = req.max_acu
                && let Some(obj) = merged.as_object_mut()
            {
                obj.insert("max_acu".to_string(), serde_json::json!(max_acu));
                obj.remove("max_credits");
            }
            payload["budget"] = merged;
        } else if let Some(max_acu) = req.max_acu {
            payload["budget"] = serde_json::json!({ "max_acu": max_acu });
        }
        if let Some(ctx) = &req.context {
            payload["context"] = ctx.clone();
        }
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        self.agent_request(
            Method::POST,
            "/v1/agent/delegate",
            "/v1/agents/delegate",
            Some(&payload),
            &opts,
        )
        .await
    }

    pub async fn list_agent_runs(
        &self,
        limit: Option<u32>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(lim) = limit {
            query.push(("limit".to_string(), lim.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/agents/runs",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_agent_run(&self, run_id: &str) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        match self
            .agent_request(
                Method::GET,
                &format!("/v1/agent/runs/{rid}"),
                &format!("/v1/agents/runs/{rid}"),
                None,
                &RequestOptions::default(),
            )
            .await
        {
            Ok(data) => Ok(data),
            Err(ClientError::Api(err)) if err.status_code == 404 => {
                if let Ok(listed) = self.list_agent_runs(Some(100)).await
                    && let Some(runs) = listed.get("runs").and_then(serde_json::Value::as_array)
                {
                    for item in runs {
                        let matched = item
                            .get("run_id")
                            .or_else(|| item.get("runId"))
                            .or_else(|| item.get("id"))
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|s| s == run_id);
                        if matched {
                            return Ok(item.clone());
                        }
                    }
                }
                Err(ClientError::Api(err))
            }
            Err(other) => Err(other),
        }
    }

    pub async fn get_agent_receipt(&self, run_id: &str) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        self.agent_request(
            Method::GET,
            &format!("/v1/agent/runs/{rid}/receipt"),
            &format!("/v1/agents/runs/{rid}/receipt"),
            None,
            &RequestOptions::default(),
        )
        .await
    }

    pub async fn resume_agent_run(
        &self,
        run_id: &str,
        decision: &str,
        note: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        let mut body = serde_json::json!({ "decision": decision });
        if let Some(n) = note {
            body["note"] = serde_json::Value::String(n.to_string());
        }
        self.agent_request(
            Method::POST,
            &format!("/v1/agent/runs/{rid}/resume"),
            &format!("/v1/agents/runs/{rid}/resume"),
            Some(&body),
            &RequestOptions::default(),
        )
        .await
    }

    pub async fn cancel_agent_run(&self, run_id: &str) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        self.agent_request(
            Method::POST,
            &format!("/v1/agent/runs/{rid}/cancel"),
            &format!("/v1/agents/runs/{rid}/cancel"),
            None,
            &RequestOptions::default(),
        )
        .await
    }

    // ---- Training (Control Plane: bff.fwdi.ai) ----

    pub async fn list_training_jobs(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/training/jobs",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_training_job(&self, job_id: &str) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/jobs/{jid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn submit_training_job(
        &self,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/training/jobs", &[], Some(spec), &opts)
            .await?;
        Ok(data)
    }

    pub async fn pause_training_job(
        &self,
        job_id: &str,
        reason: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let body = serde_json::json!({ "reason": reason });
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/training/jobs/{jid}:pause"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn resume_training_job(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/training/jobs/{jid}:resume"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn cancel_training_job(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/training/jobs/{jid}:cancel"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_training_checkpoints(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/jobs/{jid}/checkpoints"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_training_report(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/jobs/{jid}/report"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_training_scoreboard(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/jobs/{jid}/scoreboard"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_training_events(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/jobs/{jid}/events"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_training_reward_curve(
        &self,
        job_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/jobs/{jid}/reward-curve"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn deploy_training_checkpoint(
        &self,
        job_id: &str,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let jid = encode_path_segment(job_id, "job_id")?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/training/jobs/{jid}:deploy"),
                &[],
                Some(spec),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn list_training_artifacts(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/training/artifacts",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_training_artifact(
        &self,
        artifact_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let aid = encode_path_segment(artifact_id, "artifact_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/artifacts/{aid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn preview_auto_training(
        &self,
        spec: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/training/auto/preview",
                &[],
                Some(spec),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn create_auto_training_plan(
        &self,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/training/auto/plans",
                &[],
                Some(spec),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn get_auto_training_plan(
        &self,
        plan_id: &str,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(plan_id, "plan_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/training/auto/plans/{pid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn approve_auto_training_plan(
        &self,
        plan_id: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(plan_id, "plan_id")?;
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/training/auto/plans/{pid}/approve"),
                &[],
                body,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn submit_auto_training_plan(
        &self,
        plan_id: &str,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let pid = encode_path_segment(plan_id, "plan_id")?;
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/training/auto/plans/{pid}/submit"),
                &[],
                None,
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn list_datasets(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/training/datasets",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Evaluations (Control Plane: bff.fwdi.ai) ----

    pub async fn list_evals(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/evaluations/hosted",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_eval(&self, run_id: &str) -> Result<serde_json::Value, ClientError> {
        let rid = encode_path_segment(run_id, "run_id")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/evaluations/hosted/{rid}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn run_eval(
        &self,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: true,
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(
                Method::POST,
                "/v1/evaluations/hosted",
                &[],
                Some(spec),
                &opts,
            )
            .await?;
        Ok(data)
    }

    pub async fn score_eval(
        &self,
        spec: &serde_json::Value,
    ) -> Result<serde_json::Value, ClientError> {
        self.score_eval_with_idempotency(spec, None).await
    }

    pub async fn score_eval_with_idempotency(
        &self,
        spec: &serde_json::Value,
        idempotency_key: Option<String>,
    ) -> Result<serde_json::Value, ClientError> {
        let opts = RequestOptions {
            idempotent: idempotency_key.is_some(),
            idempotency_key,
            ..Default::default()
        };
        let (data, _) = self
            .grid_request(Method::POST, "/v1/evaluations", &[], Some(spec), &opts)
            .await?;
        Ok(data)
    }

    pub async fn get_eval_leaderboard(
        &self,
        environment_slug: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let mut query = Vec::new();
        if let Some(slug) = environment_slug.map(str::trim).filter(|s| !s.is_empty()) {
            query.push(("environmentSlug".to_string(), slug.to_string()));
        }
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/evaluations/leaderboard",
                &query,
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Templates (Control Plane: bff.fwdi.ai) ----

    pub async fn list_templates(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/templates",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn dry_run_template(
        &self,
        template_id: &str,
        spec: Option<&serde_json::Value>,
    ) -> Result<serde_json::Value, ClientError> {
        let tid = encode_slash_path(template_id, "template_id")?;
        let empty = serde_json::json!({});
        let body = spec.unwrap_or(&empty);
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/templates/{tid}:dry-run"),
                &[],
                Some(body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    // ---- Hosted Apps (Control Plane: bff.fwdi.ai) ----

    pub async fn list_apps(&self) -> Result<serde_json::Value, ClientError> {
        let (data, _) = self
            .grid_request(
                Method::GET,
                "/v1/agents/apps",
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn get_app(&self, slug: &str) -> Result<serde_json::Value, ClientError> {
        let s = encode_path_segment(slug, "slug")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/agents/apps/{s}"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn list_app_approvals(&self, slug: &str) -> Result<serde_json::Value, ClientError> {
        let s = encode_path_segment(slug, "slug")?;
        let (data, _) = self
            .grid_request(
                Method::GET,
                &format!("/v1/agents/apps/{s}/approvals"),
                &[],
                None,
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }

    pub async fn decide_app_approval(
        &self,
        slug: &str,
        approval_id: &str,
        decision: &str,
        note: Option<&str>,
    ) -> Result<serde_json::Value, ClientError> {
        let s = encode_path_segment(slug, "slug")?;
        let aid = encode_path_segment(approval_id, "approval_id")?;
        let mut body = serde_json::json!({ "decision": decision });
        if let Some(n) = note {
            body["notes"] = serde_json::Value::String(n.to_string());
        }
        let (data, _) = self
            .grid_request(
                Method::POST,
                &format!("/v1/agents/apps/{s}/approvals/{aid}/decide"),
                &[],
                Some(&body),
                &RequestOptions::default(),
            )
            .await?;
        Ok(data)
    }
}
