// Names and forms of the C# library for what the converted code has under another name
using System;
using System.IO;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Crypto.Parameters;

namespace Org.BouncyCastle.Asn1 {
	public partial class DerExternal {
		public Asn1ObjectDescriptor DataValueDescriptor => GetDataValueDescriptor() == null ? null : Asn1ObjectDescriptor.GetInstance(GetDataValueDescriptor());
		public DerObjectIdentifier DirectReference => GetDirectReference();
		public DerInteger IndirectReference => GetIndirectReference();
		public int Encoding => GetEncoding();
		public Asn1Object ExternalContent => GetExternalContent();
	}
	public partial class DerOctetString {
		internal static void Encode(Asn1OutputStream output, byte[] buf, int off, int len) => Encode(output, true, buf, off, len);
		internal static void Encode(Asn1OutputStream output, ReadOnlySpan<byte> buf) => Encode(output, true, buf.ToArray(), 0, buf.Length);
		internal static void Encode(Asn1OutputStream output, ReadOnlySpan<byte> one, ReadOnlySpan<byte> two) => Encode(output, true, [.. one, .. two], 0, one.Length + two.Length);
	}
}
namespace Org.BouncyCastle.Asn1.TeleTrust {
	public partial interface TeleTrusTObjectIdentifiers { public static DerObjectIdentifier rsaSignature => TeleTrusTRsaSignatureAlgorithm; }
}
namespace Org.BouncyCastle.Crypto {
	public partial interface IEntropySource {
		int GetEntropy(Span<byte> output) {
			byte[] all = GetEntropy();
			int length = System.Math.Min(output.Length, all.Length);
			all.AsSpan(0, length).CopyTo(output);
			return length;
		}
	}
}
namespace Org.BouncyCastle.Crypto.Signers {
	static class Slh {
		internal static int Length(SlhDsaParameters parameters) {
			var e = parameters.GetEngine();
			return e.N * (1 + e.K * (e.A + 1) + e.H + e.D * e.WotsLen);
		}
	}
	public partial class MLDsaSigner { public virtual string AlgorithmName => expected?.Name ?? "ML-DSA"; public virtual int GetMaxSignatureSize() => (privKey?.Parameters ?? pubKey?.Parameters ?? expected).ParameterSet.SignatureLength; }
	public partial class HashMLDsaSigner { public virtual string AlgorithmName => expected?.Name ?? "HashML-DSA"; public virtual int GetMaxSignatureSize() => (privKey?.Parameters ?? pubKey?.Parameters ?? expected).ParameterSet.SignatureLength; }
	public partial class SlhDsaSigner { public virtual string AlgorithmName => expected?.Name ?? "SLH-DSA"; public virtual int GetMaxSignatureSize() => Slh.Length(privKey?.Parameters ?? pubKey?.Parameters ?? expected); }
	public partial class HashSlhDsaSigner { public virtual string AlgorithmName => expected?.Name ?? "HashSLH-DSA"; public virtual int GetMaxSignatureSize() => Slh.Length(privKey?.Parameters ?? pubKey?.Parameters ?? expected); }
	public partial class PssSigner {
		public static PssSigner CreateRawSigner(IAsymmetricBlockCipher cipher, IDigest digest, int saltLen) => CreateRawSigner(cipher, digest, digest, saltLen, TrailerImplicit);
	}
	public partial class RsaDigestSigner { public RsaDigestSigner(IDigest digest, Asn1.X509.AlgorithmIdentifier algId) : this(digest, algId?.Algorithm) { } }
}
namespace Org.BouncyCastle.Bcpg.OpenPgp {
	public partial class PgpObjectFactory {
		public PgpObjectFactory(Stream inputStream) : this(Org.BouncyCastle.Sharpen.InputStream.From(inputStream), new global::Org.BouncyCastle.Bcpg.OpenPgp.Bc.BcKeyFingerprintCalculator()) { }
		public PgpObject NextPgpObject() => NextObject() switch { UnknownPacket p => new PgpUnknown(p), var o => (PgpObject)o };
		public PgpObjectFactory(byte[] bytes) : this(new MemoryStream(bytes, false)) { }
	}
	partial class PgpCompressedData : PgpObject { }
	partial class PgpEncryptedDataList : PgpObject { }
	partial class PgpExperimental : PgpObject { }
	partial class PgpKeyRing : PgpObject { }
	partial class PgpLiteralData : PgpObject { }
	partial class PgpMarker : PgpObject { }
	partial class PgpOnePassSignatureList : PgpObject { }
	partial class PgpPadding : PgpObject { }
	partial class PgpPublicKey : PgpObject { }
	partial class PgpReserved : PgpObject { }
	partial class PgpSecretKey : PgpObject { }
	partial class PgpSignatureList : PgpObject { }
	partial class PgpTrust : PgpObject { }
	/// <summary>An unknown packet, kept as raw data.</summary>
	public partial class PgpUnknown : PgpObject {
		readonly UnknownPacket packet;
		internal PgpUnknown(UnknownPacket packet) => this.packet = packet;
		public bool IsCritical => packet.IsCritical;
		public PacketTag PacketTag => packet.PacketTag;
	}
}
namespace Org.BouncyCastle.Asn1.X509 {
	public partial class NameConstraints {
		public GeneralSubtrees PermittedSubtreesValue => GeneralSubtrees.GetInstance(PermittedSubtrees);
		public GeneralSubtrees ExcludedSubtreesValue => GeneralSubtrees.GetInstance(ExcludedSubtrees);
	}
}
namespace Org.BouncyCastle.Asn1.Cms {
	public partial class RecipientIdentifier { public RecipientIdentifier(X509.SubjectKeyIdentifier id) : this((Asn1Object)new DerTaggedObject(false, 0, id.ToAsn1Object())) { } }
	public partial class SignerIdentifier { public SignerIdentifier(X509.SubjectKeyIdentifier id) : this((Asn1Object)new DerTaggedObject(false, 0, id.ToAsn1Object())) { } }
}
namespace Org.BouncyCastle.Asn1 {
	/// <summary>Passes everything on and leaves the stream open at the end.</summary>
	sealed class OpenStream(Stream s) : global::Org.BouncyCastle.Utilities.IO.FilterStream(s) {
		protected override void Dispose(bool disposing) { if (disposing) Flush(); }
	}
}
namespace Org.BouncyCastle.Crypto.Parameters {
	public partial class MLDsaKeyGenerationParameters { public MLDsaKeyGenerationParameters(Security.SecureRandom random, Asn1.DerObjectIdentifier parametersOid) : this(random, Utilities.Utils.MldsaParamsLookup(parametersOid) ?? throw new System.ArgumentException("unrecognised parameters: " + parametersOid)) { } }
	public partial class SlhDsaKeyGenerationParameters { public SlhDsaKeyGenerationParameters(Security.SecureRandom random, Asn1.DerObjectIdentifier parametersOid) : this(random, Utilities.Utils.SlhdsaParamsLookup(parametersOid) ?? throw new System.ArgumentException("unrecognised parameters: " + parametersOid)) { } }
	public partial class MLKemKeyGenerationParameters { public MLKemKeyGenerationParameters(Security.SecureRandom random, Asn1.DerObjectIdentifier parametersOid) : this(random, Utilities.Utils.MlkemParamsLookup(parametersOid) ?? throw new System.ArgumentException("unrecognised parameters: " + parametersOid)) { } }
}
namespace Org.BouncyCastle.Crypto.Digests {
	public abstract partial class BufferBaseDigest {
		public virtual void BlockUpdate(System.ReadOnlySpan<byte> input) { byte[] all = input.ToArray(); BlockUpdate(all, 0, all.Length); }
		public virtual int DoFinal(System.Span<byte> output) { if (output.Length < GetDigestSize()) throw new OutputLengthException("output buffer is too short"); byte[] all = new byte[GetDigestSize()]; int n = DoFinal(all, 0); all.AsSpan(0, n).CopyTo(output); return n; }
	}
}
namespace Org.BouncyCastle.Math.EC.Rfc8032 {
	public abstract partial class Ed25519 { public enum Algorithm { Ed25519 = 0, Ed25519ctx = 1, Ed25519ph = 2 } }
	public abstract partial class Ed448 { public enum Algorithm { Ed448 = 0, Ed448ph = 1 } }
}
namespace Org.BouncyCastle.Security {
	public partial class SecureRandom {
		public static SecureRandom GetInstance(string algorithm) => GetInstance(algorithm, autoSeed: true);
		public static SecureRandom GetInstance(string algorithm, bool autoSeed) {
			ArgumentNullException.ThrowIfNull(algorithm);
			if (algorithm.EndsWith("PRNG", StringComparison.OrdinalIgnoreCase) && DigestUtilities.GetDigest(algorithm[..^4]) is { } digest) {
				var generator = new Crypto.Prng.DigestRandomGenerator(digest);
				if (autoSeed) generator.AddSeedMaterial(System.Security.Cryptography.RandomNumberGenerator.GetBytes(2 * digest.GetDigestSize()));
				return new SecureRandom(generator);
			}
			throw new ArgumentException("Unrecognised PRNG algorithm: " + algorithm, nameof(algorithm));
		}
		public SecureRandom(Crypto.Prng.IRandomGenerator generator, int autoSeedLengthInBytes) : this(generator) =>
			generator.AddSeedMaterial(System.Security.Cryptography.RandomNumberGenerator.GetBytes(autoSeedLengthInBytes));
	}
}
namespace Org.BouncyCastle.Crypto.Parameters {
	public partial class MLDsaPrivateKeyParameters {
		internal byte[] SignInternal(byte[] rnd, byte[] msg, int msgOff, int msgLen) {
			var engine = Signers.MLDsa.MLDsaEngine.GetInstance(Parameters, null);
			engine.InitSign(tr, false, null);
			return engine.SignInternal(msg.AsSpan(msgOff, msgLen).ToArray(), msgLen, rho, k, t0, s1, s2, rnd);
		}
	}
	public partial class MLDsaPublicKeyParameters {
		internal bool VerifyInternal(byte[] msg, int msgOff, int msgLen, byte[] sig) {
			var engine = Signers.MLDsa.MLDsaEngine.GetInstance(Parameters, null);
			engine.InitVerify(rho, t1, false, null);
			var digest = engine.GetShake256Digest();
			digest.BlockUpdate(msg, msgOff, msgLen);
			return engine.VerifyInternal(sig, sig.Length, digest, rho, t1);
		}
	}
	public partial class SlhDsaPrivateKeyParameters {
		internal byte[] SignInternal(byte[] optRand, byte[] msg, int msgOff, int msgLen) =>
			Signers.SlhDsa.SlhDsaEngine.InternalGenerateSignature(Parameters, sk.seed, sk.prf, pk.seed, pk.root, null, msg.AsSpan(msgOff, msgLen).ToArray(), optRand ?? pk.seed);
	}
	public partial class SlhDsaPublicKeyParameters {
		internal bool VerifyInternal(byte[] msg, int msgOff, int msgLen, byte[] signature) =>
			Signers.SlhDsa.SlhDsaEngine.InternalVerifySignature(Parameters, GetSeed(), GetRoot(), null, msg.AsSpan(msgOff, msgLen).ToArray(), signature);
	}
	public partial class MLKemPublicKeyParameters {
		internal Tuple<byte[], byte[]> InternalEncapsulate(byte[] randBytes) {
			byte[][] both = Kems.MLKem.MLKemEngine.GetInstance(Parameters).KemEncrypt(this, randBytes);
			return Tuple.Create(both[1], both[0]);
		}
	}
}
namespace Org.BouncyCastle.Crypto.Digests {
	public partial class ShakeDigest { protected virtual int OutputFinal(byte[] output, int outOff, int outLen, byte partialByte, int partialBits) => DoFinal(output, outOff, outLen, partialByte, partialBits); }
}
namespace Org.BouncyCastle.Crypto.Engines {
	public abstract partial class AeadBaseEngine {
		public virtual void ProcessAadBytes(ReadOnlySpan<byte> input) => ProcessAadBytes(input.ToArray(), 0, input.Length);
		public virtual int ProcessByte(byte input, Span<byte> output) => ProcessBytes([input], output);
		public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output) {
			byte[] result = new byte[GetUpdateOutputSize(input.Length)];
			if (output.Length < result.Length) throw new OutputLengthException("output buffer too short");
			int length = ProcessBytes(input.ToArray(), 0, input.Length, result, 0);
			result.AsSpan(0, length).CopyTo(output);
			return length;
		}
		public virtual int DoFinal(Span<byte> output) {
			byte[] result = new byte[GetOutputSize(0)];
			if (output.Length < result.Length) throw new OutputLengthException("output buffer too short");
			int length = DoFinal(result, 0);
			result.AsSpan(0, length).CopyTo(output);
			return length;
		}
	}
}
namespace Org.BouncyCastle.Tls {
	public abstract partial class TlsProtocol { TlsStream both; public virtual Stream Stream => m_blocking ? both ??= new TlsStream(this) : throw new InvalidOperationException("Cannot use Stream in non-blocking mode! Use OfferInput()/OfferOutput() instead."); }
	public partial class TlsClientProtocol { public TlsClientProtocol(Stream stream) : this(stream, stream) { } }
	public partial class TlsServerProtocol { public TlsServerProtocol(Stream stream) : this(stream, stream) { } }
	public abstract partial class TlsUtilities { public static System.Collections.Generic.IList<T> VectorOfOne<T>(T obj) => new System.Collections.Generic.List<T> { obj }; }
}
namespace Org.BouncyCastle.Asn1.Cmp {
	public partial class PkiStatusInfo {
		public PkiStatusInfo(int status) : this(PkiStatusEncodable.GetInstance(DerInteger.ValueOf(status))) { }
		public PkiStatusInfo(int status, PkiFreeText statusString) : this(PkiStatusEncodable.GetInstance(DerInteger.ValueOf(status)), statusString) { }
		public PkiStatusInfo(int status, PkiFreeText statusString, PkiFailureInfo failInfo) : this(PkiStatusEncodable.GetInstance(DerInteger.ValueOf(status)), statusString, failInfo) { }
	}
}
namespace Org.BouncyCastle.Asn1.X509 {
	public partial class PolicyMappings {
		public PolicyMappings(System.Collections.Generic.IDictionary<DerObjectIdentifier, DerObjectIdentifier> mappings) : this(
			System.Array.ConvertAll(System.Linq.Enumerable.ToArray(mappings.Keys), CertPolicyID.GetInstance), System.Array.ConvertAll(System.Linq.Enumerable.ToArray(mappings.Values), CertPolicyID.GetInstance)) { }
	}
	public partial class NameConstraints {
		public NameConstraints(GeneralSubtrees permittedSubtrees, GeneralSubtrees excludedSubtrees) : this(Trees(permittedSubtrees), Trees(excludedSubtrees)) { }
		static GeneralSubtree[] Trees(GeneralSubtrees trees) => trees == null ? null : System.Array.ConvertAll(Asn1Sequence.GetInstance(trees.ToAsn1Object()).ToArray(), GeneralSubtree.GetInstance);
	}
}
namespace Org.BouncyCastle.Asn1 {
	public partial class DerUtcTime { public DerUtcTime(DateTime dateTime, int twoDigitYearMax) : this(Checked(dateTime, twoDigitYearMax)) { } static DateTime Checked(DateTime time, int max) => time.ToUniversalTime().Year is var year && year > max - 100 && year <= max ? time : throw new ArgumentOutOfRangeException(nameof(time)); }
}
namespace Org.BouncyCastle.Bcpg.OpenPgp {
	partial class PgpUtilities {
		static void CheckLimits() {
			foreach (var (name, least) in new[] { (global::Org.BouncyCastle.Utilities.Properties.Argon2MaxMemoryExp, 3), (global::Org.BouncyCastle.Utilities.Properties.Argon2MaxParallelism, 1), (global::Org.BouncyCastle.Utilities.Properties.Argon2MaxPasses, 1) })
				if (global::Org.BouncyCastle.Utilities.Properties.AsInteger(name, least) < least) throw new PgpException("invalid limit", new InvalidOperationException(name + " out of range"));
		}
	}
}

namespace Org.BouncyCastle.Utilities.Bzip2 {
	public partial class CBZip2InputStream {
		// A failure is reported at once, not only with the next call, as the span overload does
		public override int ReadInto(byte[] buffer, int offset, int count) {
			int read = 0;
			for (int b; read < count && (b = Read()) >= 0; read++) buffer[offset + read] = (byte)b;
			return read == 0 && count > 0 ? -1 : read;
		}
	}
}

namespace Org.BouncyCastle.Pqc.Crypto.Falcon {
	public partial class FalconPublicKeyParameters { public byte[] GetEncoded() => GetH(); }
}
namespace Org.BouncyCastle.Pqc.Crypto.Hqc {
	internal partial class HqcEngine {
		internal void ReedSolomonEncode(byte[] cdw, byte[] msg) => ReedSolomon.Encode(cdw, msg, m_n1, m_k, m_generatorPoly);
		internal void ReedSolomonDecode(byte[] msg, byte[] cdw) => ReedSolomon.Decode(msg, (byte[])cdw.Clone(), m_n1, m_fft, m_delta, m_k, m_generatorPoly.Length);
	}
}
namespace Org.BouncyCastle.Pqc.Crypto.Lms {
	public partial class LmsParameters {
		// What SP 800-208 sec. 4 asks of the levels of a key; a hash function is its digest and its output length
		internal bool UsesOneHashFunction() => lmSigParam.M == lmOTSParam.N && lmSigParam.DigestOid.Equals(lmOTSParam.DigestOid);
		internal bool UsesSameLmsHashFunctionAs(LmsParameters other) => lmSigParam.M == other.lmSigParam.M && lmSigParam.DigestOid.Equals(other.lmSigParam.DigestOid);
	}
	public partial class HssPrivateKeyParameters {
		// A hierarchy does not change, so its lists are made once: who gets the same list twice knows that nothing happened in between
		partial class Hierarchy {
			internal volatile System.Collections.Generic.IList<LmsPrivateKeyParameters> NetKeys;
			internal volatile System.Collections.Generic.IList<LmsSignature> NetSig;
		}
	}
}
