use std::{io::Write, sync::Arc};

use super::*;
use crate::SevenZMethodConfiguration;
#[derive(Debug, Clone, Default)]
pub struct UnpackInfo {
    pub folders: Vec<FolderInfo>,
}

impl UnpackInfo {
    pub fn add(&mut self, methods: Arc<Vec<SevenZMethodConfiguration>>, sizes: Vec<u64>, crc: u32) {
        self.folders.push(FolderInfo {
            methods,
            sizes,
            crc,
            num_sub_unpack_streams: 1,
            ..Default::default()
        })
    }

    pub fn add_multiple(
        &mut self,
        methods: Arc<Vec<SevenZMethodConfiguration>>,
        sizes: Vec<u64>,
        crc: u32,
        num_sub_unpack_streams: u64,
        sub_stream_sizes: Vec<u64>,
        sub_stream_crcs: Vec<u32>,
    ) {
        self.folders.push(FolderInfo {
            methods,
            sizes,
            crc,
            num_sub_unpack_streams,
            sub_stream_crcs,
            sub_stream_sizes,
        })
    }

    pub fn write_to<H: Write>(&mut self, header: &mut H) -> std::io::Result<()> {
        header.write_u8(K_UNPACK_INFO)?;
        header.write_u8(K_FOLDER)?;
        write_u64(header, self.folders.len() as u64)?;
        header.write_u8(0)?;
        let mut cache = Vec::with_capacity(32);
        for folder in self.folders.iter() {
            folder.write_to(header, &mut cache)?;
        }
        header.write_u8(K_CODERS_UNPACK_SIZE)?;
        for folder in self.folders.iter() {
            for size in folder.sizes.iter().copied() {
                write_u64(header, size)?;
            }
        }
        header.write_u8(K_CRC)?;
        header.write_u8(1)?; //all defined
        for folder in self.folders.iter() {
            header.write_u32::<LittleEndian>(folder.crc)?;
        }
        header.write_u8(K_END)?;
        Ok(())
    }

    pub(crate) fn write_substreams<H: Write>(&self, header: &mut H) -> std::io::Result<()> {
        // RustRAR patch: only emit the sections a reader needs.
        // The upstream writer always emitted kNumUnpackStream, kSize
        // and a kCRC section claiming "all defined" while writing
        // zero digests for single-substream folders (their CRC is
        // already the folder CRC in UnpackInfo). libarchive reads a
        // digest per folder there, desyncs, and rejects the whole
        // archive as damaged/malformed; 7-Zip tolerates it. Per the
        // 7z format, substream digests are present only for folders
        // with more than one substream (or no folder digest, which
        // this writer always emits). The SubStreamsInfo block itself
        // stays present even when empty: libarchive rejects a main
        // StreamsInfo without it.
        header.write_u8(K_SUB_STREAMS_INFO)?;
        let multi: Vec<&FolderInfo> = self
            .folders
            .iter()
            .filter(|f| f.num_sub_unpack_streams > 1)
            .collect();
        if !multi.is_empty() {
            header.write_u8(K_NUM_UNPACK_STREAM)?;
            for f in &self.folders {
                write_u64(header, f.num_sub_unpack_streams)?;
            }
            header.write_u8(K_SIZE)?;
            for f in &multi {
                // All but the last substream size; the last is the
                // folder unpack size minus the rest.
                for size in f.sub_stream_sizes.iter().take(f.sub_stream_sizes.len() - 1) {
                    write_u64(header, *size)?;
                }
            }
            if multi
                .iter()
                .all(|f| f.sub_stream_crcs.len() as u64 == f.num_sub_unpack_streams)
            {
                header.write_u8(K_CRC)?;
                header.write_u8(1)?; // all crc defined
                for f in &multi {
                    for crc in &f.sub_stream_crcs {
                        header.write_u32::<LittleEndian>(*crc)?;
                    }
                }
            }
        }
        header.write_u8(K_END)?;

        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct FolderInfo {
    pub methods: Arc<Vec<SevenZMethodConfiguration>>,
    // pub bind_pairs: Vec<BindPair>,
    pub sizes: Vec<u64>,
    pub crc: u32,
    pub num_sub_unpack_streams: u64,
    pub sub_stream_sizes: Vec<u64>,
    pub sub_stream_crcs: Vec<u32>,
}

impl FolderInfo {
    pub fn write_to<W: Write>(&self, header: &mut W, cache: &mut Vec<u8>) -> std::io::Result<()> {
        cache.clear();
        let mut num_coders = 0;
        for mc in self.methods.iter() {
            num_coders += 1;
            self.write_single_codec(mc, cache)?;
        }
        write_u64(header, num_coders as u64)?;
        header.write_all(cache)?;
        for i in 0..num_coders - 1 {
            write_u64(header, i as u64 + 1)?;
            write_u64(header, i as u64)?;
        }
        Ok(())
    }

    fn write_single_codec<H: Write>(
        &self,
        mc: &SevenZMethodConfiguration,
        out: &mut H,
    ) -> std::io::Result<()> {
        let id = mc.method.id();
        let mut temp = [0u8; 256];
        let props = encoders::get_options_as_properties(mc.method, mc.options.as_ref(), &mut temp);
        let mut codec_flags = id.len() as u8;
        if !props.is_empty() {
            codec_flags |= 0x20;
        }
        out.write_u8(codec_flags)?;
        out.write_all(id)?;
        if !props.is_empty() {
            out.write_u8(props.len() as u8)?;
            out.write_all(props)?;
        }
        Ok(())
    }
}
