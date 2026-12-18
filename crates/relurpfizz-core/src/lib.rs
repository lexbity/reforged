#![deny(clippy::cast_possible_truncation, clippy::cast_precision_loss)]
pub use lora::Ordering;
pub use pipeline::CalibrationStatus;
pub use pipeline::ModelCategory;
pub use pipeline::Pipeline;
use std::sync::OnceLock;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;

pub const MISTRALRS_GIT_REVISION: &str = match option_env!("MISTRALRS_GIT_REVISION") {
    Some(value) => value,
    None => "unknown",
};
pub const MISTRALRS_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const DEFAULT_PREFIX_CACHE_N: usize = 16;

mod adapter;
mod audio_output;
pub use audio_output::{
    decode_generated_wav, encode_audio_pcm, encode_audio_pcm_with_speed,
    encode_audio_pcm_with_speed_async,
};
mod cuda;
mod device_map;
mod lora;
mod input_audio;
mod logger;
pub use logger::IntervalLogger;
mod model_loader;
mod moe;
mod ops;
pub use input_audio::{input_audio_data_url, MAX_INPUT_AUDIO_BYTES};
mod video_input;
pub use model_loader::{
    get_auto_device_map_params, get_model_dtype, get_tgt_non_granular_index, LoaderBuilder,
};
pub use video_input::{
    sample_frame_indices, VideoFrameSampling, VideoInput, DEFAULT_VIDEO_FRAME_LIMIT,
};
mod embedding_models;
mod flashinfer;
mod kv_cache;

mod model_selected;
pub use model_selected::ModelSelected;
pub use toml_selector::{get_toml_selected_model_device_map_params, get_toml_selected_model_dtype};

mod amoe;
mod attention;
mod block_diffusion;
mod diagnostics;
mod diffusion_models;
pub mod distributed;
mod gdn;
mod gguf;
pub mod layers;
mod layers_masker;
mod layers_utils;
pub mod matformer;
pub mod memory_plan;
mod mla;
pub mod model_metadata;
mod models;
mod paged_attention;
mod perf_flags;
mod pipeline;
mod prefix_cacher;
pub mod reasoning_parsers;
pub mod remote_fetch;
mod request;
pub mod resource_plan;
mod response;
mod sampler;
mod scheduler;
mod sequence;
mod special_text;
pub mod speculative;
mod speech_models;
mod toml_selector;
mod tools;
mod topology;
mod utils;
mod vision_models;
mod xlora_models;

pub use diagnostics::{
    check_hf_gated_access, collect_system_info, run_doctor, BuildInfo, CpuInfo, DeviceInfo,
    DoctorCheck, DoctorReport, DoctorStatus, HfConnectivityInfo, MemoryInfo, SystemInfo,
};
mod tuning;
pub use tuning::{
    auto_tune, AutoTuneRequest, AutoTuneResult, FitStatus, QualityTier, TuneCandidate, TuneProfile,
};

pub(crate) use adapter::AdapterLease;
#[doc(hidden)]
pub use adapter::DynamicLoraRuntime;
pub use adapter::{
    AdapterGenerationId, AdapterGenerationParseError, AdapterSelection, LoraAdapterError,
    LoraAdapterFiles, LoraAdapterInfo, LoraAdapterLoadPolicy, LoraAdapterRoute, LoraAdapterSpec,
    LoraAdapterSpecParseError, LoraResidentGenerationInfo, LoraRuntimeConfig, LoraRuntimeStatus,
    DEFAULT_LORA_MAX_ADAPTERS, DEFAULT_LORA_MAX_BYTES, DEFAULT_LORA_MAX_RANK, MAX_LORA_ALIAS_BYTES,
};
pub use amoe::{AnyMoeConfig, AnyMoeExpertType};
pub use device_map::{
    DeviceLayerMapMetadata, DeviceMapMetadata, DeviceMapSetting, LayerDeviceMapper,
};
pub use gguf::{GGUFArchitecture, GGUF_MULTI_FILE_DELIMITER};
pub use memory_plan::{ExecutionMemoryLimits, MemoryGoal};
pub use mistralrs_audio::AudioInput;
pub use mistralrs_quant::{IsqBits, IsqType};
pub use paged_attention::{PagedAttentionConfig, PagedCacheType, PrefixCacheCapacity};
pub use pipeline::hf::{
    get_model_file, hf_home_dir, hf_hub_cache_dir, hf_token_path, is_hf_hub_offline,
    list_model_files, probe_hf_repo_files, read_model_file_range, try_get_model_file,
    HF_HUB_OFFLINE_ENV,
};
pub use pipeline::{
    chat_template::{is_chat_template_request_error, ChatTemplate},
    expand_isq_value, expand_uqff_shards, parse_isq_value, parse_uqff_shard,
    resolve_uqff_report_output, resolve_uqff_shorthand, ActivationMemoryContext,
    ActivationMemoryEstimate, AdapterPaths, AnyMoeLoader, AnyMoePipeline, AutoDeviceMapParams,
    AutoLoader, AutoLoaderBuilder, DiffusionGenerationParams, DiffusionLoader,
    DiffusionLoaderBuilder, DiffusionLoaderType, EmbeddingLoader, EmbeddingLoaderBuilder,
    EmbeddingLoaderType, EmbeddingModelPaths, EmbeddingSpecificConfig, GGMLLoader,
    GGMLLoaderBuilder, GGMLSpecificConfig, GGUFLoader, GGUFLoaderBuilder, GGUFSpecificConfig,
    GemmaLoader, HfConfigOverrides, Idefics2Loader, IsqOrganization, LLaVALoader, LLaVANextLoader,
    LlamaLoader, Loader, LocalModelPaths, MistralLoader, MixtralLoader, Modalities, ModelDownload,
    ModelKind, ModelPaths, MultimodalLoader, MultimodalLoaderBuilder, MultimodalLoaderType,
    MultimodalPromptPrefixer, MultimodalSpecificConfig, NormalLoader, NormalLoaderBuilder,
    NormalLoaderType, NormalSpecificConfig, Phi2Loader, Phi3Loader, Phi3VLoader, Qwen2Loader,
    ResolvedLoraAdapter, SpeechLoader, SpeechPipeline, Starcoder2Loader, SupportedModality,
    TokenSource, UqffWriteConfig, UQFF_MULTI_FILE_DELIMITER,
};
pub use request::{
    resolve_reasoning_controls, CalibrationAction, CalibrationRequest, ChatAudioConfig,
    ChatAudioFormat, ChatAudioMode, ChatAudioRequest, Constraint, DetokenizationRequest,
    ImageGenerationResponseFormat, LlguidanceGrammar, MessageContent, NormalRequest,
    ReasoningControlError, ReasoningEffort, ReasoningEffortParseError, Request, RequestMessage,
    ResolvedReasoningControls, TokenizationRequest, DEFAULT_ENABLE_THINKING,
};
pub use resource_plan::{
    plan_paged_kv, PagedKvModelRequest, PagedKvPlan, PagedKvPolicy, RuntimeResourcePlanOptions,
};
pub use response::*;
pub use sampler::{
    CustomLogitsProcessor, DrySamplingParams, ModelGenerationDefaults, SamplingParams, StopTokens,
    TopLogprob,
};
pub use scheduler::{
    DefaultSchedulerMethod, SchedulerConfig, DEFAULT_MAX_DECODE_STEPS_BEFORE_PREFILL,
    DEFAULT_MAX_NUM_BATCHED_TOKENS, DEFAULT_MAX_PREFILL_CHUNK_TOKENS,
};
pub use speculative::{
    reserve_external_mtp_memory, reserve_external_mtp_memory_with_runtime, MtpConfig,
    MtpDraftSamplingMethod, MtpRuntimeConfig, SpeculativeConfig,
};
pub use speech_models::{utils as speech_utils, SpeechGenerationConfig, SpeechLoaderType};
use toml_selector::{TomlLoaderArgs, TomlSelector};
pub use tools::{
    AllowedToolChoice, AllowedToolsMode, AllowedToolsToolChoice, AllowedToolsToolChoiceType,
    BuiltinToolChoice, BuiltinToolChoiceType, CalledFunction, Function, NamedFunctionToolChoice,
    Tool, ToolCallResponse, ToolCallType, ToolChoice, ToolType,
};
pub use topology::{LayerTopology, Topology};
pub use utils::debug::{
    default_mistralrs_filter, initialize_logging, initialize_logging_with_filter,
    initialize_mistralrs_logging, LogVerbosity,
};
pub use utils::memory_usage::MemoryUsage;
pub use utils::normal::{ModelDType, TryIntoDType};
pub use utils::{paged_attn_supported, using_flash_attn};

// re-export llguidance for easier LlguidanceGrammar construction
pub use llguidance;

/// `true` if `MISTRALRS_DEBUG=1`
pub(crate) static DEBUG: AtomicBool = AtomicBool::new(false);
pub static GLOBAL_HF_CACHE: OnceLock<PathBuf> = OnceLock::new();

/// Set the process-wide Hugging Face cache path before model discovery.
pub fn set_hf_cache_path(path: impl Into<PathBuf>) {
    GLOBAL_HF_CACHE.get_or_init(|| path.into());
}
