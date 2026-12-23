mod error;
mod format;
mod limits;
mod media;
mod request;

pub use self::error::ConversionError;
pub use self::format::MediaFormat;
pub(super) use self::limits::PNG_SIGNATURE;
pub use self::limits::{
    ConversionLimits, MAX_CONVERSION_INPUT_BYTES, MAX_CONVERSION_OUTPUT_BYTES, MAX_CSV_COLUMNS,
    MAX_CSV_ROWS, MAX_EXTERNAL_FORMAT_LEN, MAX_IMAGE_DIMENSION, MAX_MEDIA_FRAMES, MAX_WAV_CHANNELS,
    MAX_WAV_SAMPLE_RATE, MIN_WAV_SAMPLE_RATE,
};
pub use self::media::{ExtractedMediaFrame, ParsedWav, WavHeader};
pub use self::request::{
    ConversionDirection, ConversionRequest, ConversionResult, ConversionRoute, DeviceClass,
    MediaMetadata,
};
