using System;
using System.IO;
using System.Threading;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsPrivateKeyParameters
    {
        // The number of tree nodes eligible for the cache (nodes 1 .. CacheTopLimit - 1: the top six levels of the
        // tree), in memory and in the persisted trailer alike. Mirrors the interned-key table size in the bc-java
        // implementation, which defines the interchange format's cache-count limit.
        private const int CacheTopLimit = 64;

        internal static LmsPrivateKeyParameters Parse(BinaryReader binaryReader)
        {
            LmsPrivateKeyParameters key = ParseCore(binaryReader, GetMaxSeedLength());

            //
            // Anything after the master secret is a cache of the top of the Merkle tree (see GetEncoded). Priming
            // it here means the first signature made after the key is decoded does not have to rebuild the whole
            // tree, which otherwise costs about as much as key generation. For a standalone key the cache is
            // optional trailing data rather than a new version, matching the bc-java interchange format - at the
            // cost of it being absent rather than malformed when a stream supplies no more bytes. Component keys
            // inside an HSS private key share their stream with the keys and signatures that follow, so "more
            // data" means nothing there - they are read via ParseComponentKey, where the enclosing HSS encoding's
            // version dictates whether the cache field is present (bc-java github #2365).
            //
            // Ask the reader, not the stream: BinaryReader buffers internally by an unspecified amount, so the
            // base stream's position and length say nothing about what the reader has left to give. ReadBytes
            // returns fewer bytes than asked for only at the end of the stream, so none of them is the field
            // being absent and one to three of them is a count cut short.
            //
            byte[] cacheCount = binaryReader.ReadBytes(4);
            if (cacheCount.Length != 0)
            {
                if (cacheCount.Length != 4)
                    throw new EndOfStreamException("truncated tree cache node count in LMS private key");

                ReadTreeCache(binaryReader, key, (int)Pack.BE_To_UInt32(cacheCount));
            }

            return key;
        }

        private static LmsPrivateKeyParameters ParseCore(BinaryReader binaryReader, int maxSeedLength)
        {
            int version = BinaryReaders.ReadInt32BigEndian(binaryReader);
            if (version != 0)
                throw new IOException("expected version 0 lms private key");

            LMSigParameters sigParameter = LMSigParameters.ParseByID(binaryReader);
            LMOtsParameters otsParameter = LMOtsParameters.ParseByID(binaryReader);

            byte[] I = BinaryReaders.ReadBytesFully(binaryReader, 16);

            int q = BinaryReaders.ReadInt32BigEndian(binaryReader);

            int maxQ = BinaryReaders.ReadInt32BigEndian(binaryReader);

            // q selects the LM-OTS leaf and maxQ bounds it, so a stored value outside the tree is not a
            // harmless oddity: the key signs with a one-time key the public key does not commit to, and the
            // signature simply does not verify (bc-java github #2414). RFC 8554 sec. 5.3 has 0 <= q < 2^h;
            // maxQ is 2^h for a whole key and lower for a shard (ExtractKeyShard), and q == maxQ is the
            // legitimate exhausted state.
            int twoToH = 1 << sigParameter.H;
            if (q < 0 || maxQ < 0 || maxQ > twoToH || q > maxQ)
                throw new IOException(
                    $"LMS private key q/maxQ out of range: q={q} maxQ={maxQ} 2^h={twoToH}");

            int l = BinaryReaders.ReadInt32BigEndian(binaryReader);
            if (l < sigParameter.M)
            {
                // SP 800-208 sec. 6.1 requires SEED to be n bytes; GenerateKey has always required m
                throw new IOException($"master secret length is less than {sigParameter.M}: {l}");
            }

            // SP 800-208 sec. 6.1 makes SEED n bytes, so anything beyond m is interchange slack, and the ceiling
            // keeps what is committed on the strength of a length field finite where the stream has no known
            // length for ReadBytesFully to refuse it against. A ceiling below m is ignored: SEED cannot be shorter
            // than m, so it would refuse every key. The limit is the caller's, read once for the whole encoding.
            if (l > System.Math.Max(sigParameter.M, maxSeedLength))
                throw new IOException($"master secret length exceeds {maxSeedLength}: {l}");

            byte[] masterSecret = BinaryReaders.ReadBytesFully(binaryReader, l);

            return new LmsPrivateKeyParameters(LmsParameters.Create(sigParameter, otsParameter), q, I, maxQ, masterSecret);
        }

        private static void ReadTreeCache(BinaryReader binaryReader, LmsPrivateKeyParameters key, int cacheCount)
        {
            if (cacheCount < 0 || cacheCount >= CacheTopLimit)
                throw new IOException($"tree cache node count out of range: {cacheCount}");
            // 1 is a complete top of tree, but a root alone has nothing to be checked against (see ValidateTreeCache)
            if (cacheCount == 1)
                throw new IOException("tree cache of the root alone cannot be checked for consistency");
            if (cacheCount != 0 && (cacheCount < 3 || ((cacheCount + 1) & cacheCount) != 0))
                throw new IOException("tree cache node count is not a complete top of tree: " + cacheCount);

            int m = key.SigParameters.M;
            // Only the total length is a safe bound: the reader makes no promise about read-ahead
            if (Streams.TryGetLength(binaryReader.BaseStream, out long length) && (long)cacheCount * m > length)
                throw new IOException($"tree cache length exceeded {length}");

            byte[][] cachedT = new byte[cacheCount + 1][];
            for (int r = 1; r <= cacheCount; r++)
            {
                cachedT[r] = BinaryReaders.ReadBytesFully(binaryReader, m);
            }

            ValidateTreeCache(key, cachedT, cacheCount);

            key.PrimeTreeCache(cachedT);
        }

        internal static LmsPrivateKeyParameters Parse(byte[] buf, int off, int len) =>
            BinaryReaders.Parse(Parse, buf, off, len, "LMS private key");

        internal static LmsPrivateKeyParameters Parse(byte[] buf, int off, int len, LmsPublicKeyParameters publicKey)
        {
            LmsPrivateKeyParameters pKey = Parse(buf, off, len);

            // The public key that arrived alongside the private one is authoritative, so where the tree
            // already carries its root node in the cache it costs nothing to confirm the two agree. That
            // catches a tree cache which is internally consistent but belongs to a different key - the one
            // corruption the node-by-node check in ValidateTreeCache cannot see. It is deliberately skipped
            // when the root is not cached: recomputing it there means rebuilding the whole tree, which is the
            // work the cache exists to avoid (bc-java github #2414).
            if (publicKey != null)
            {
                // cross-check rather than adopt, as the HSS twin does; the root only where it is cached
                if (!Arrays.AreEqual(pKey.I, publicKey.GetI()) ||
                    pKey.SigParameters.ID != publicKey.GetSigParameters().ID ||
                    pKey.OtsParameters.ID != publicKey.GetOtsParameters().ID)
                {
                    throw new IOException("LMS public key does not match the private key");
                }

                byte[] cachedRoot = pKey.PeekRootT();

                if (cachedRoot != null && !Arrays.AreEqual(cachedRoot, publicKey.GetT1()))
                    throw new IOException("LMS private key tree cache does not match the public key");

                // Having checked it, keep it: the root is the one part of the tree a decoded key does not
                // necessarily carry, and deriving it would cost a full rebuild.
                Volatile.Write(ref pKey.publicKey, publicKey);
            }

            return pKey;
        }

        /// <summary>Return the sig parameters.</summary>
        [Obsolete("Use 'SigParameters' instead")]
        public LMSigParameters GetSigParameters() => SigParameters;

        /// <summary>Return the ots parameters.</summary>
        [Obsolete("Use 'OtsParameters' instead")]
        public LMOtsParameters GetOtsParameters() => OtsParameters;
    }
}
