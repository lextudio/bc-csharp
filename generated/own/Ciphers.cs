// The surface of the C# library for ciphers, key generators and passwords
using System;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto {
	public partial class BufferedBlockCipher : IBufferedCipher {
		public virtual string AlgorithmName => GetUnderlyingCipher().AlgorithmName;
		static byte[] Cut(byte[] output, int length) => length == output.Length ? output : output[..length];
		public virtual byte[] ProcessByte(byte input) {
			byte[] output = new byte[GetUpdateOutputSize(1)];
			int length = ProcessByte(input, output, 0);
			return length == 0 ? null : Cut(output, length);
		}
		public virtual int ProcessByte(byte input, Span<byte> output) {
			byte[] made = ProcessByte(input);
			made?.CopyTo(output);
			return made?.Length ?? 0;
		}
		public virtual byte[] ProcessBytes(byte[] input) => ProcessBytes(input, 0, input.Length);
		public virtual byte[] ProcessBytes(byte[] input, int inOff, int length) {
			ArgumentNullException.ThrowIfNull(input);
			if (length < 1) return null;
			byte[] output = new byte[GetUpdateOutputSize(length)];
			int made = ProcessBytes(input, inOff, length, output, 0);
			return made == 0 ? null : Cut(output, made);
		}
		public virtual int ProcessBytes(byte[] input, byte[] output, int outOff) => ProcessBytes(input, 0, input.Length, output, outOff);
		public virtual int ProcessBytes(ReadOnlySpan<byte> input, Span<byte> output) {
			byte[] made = ProcessBytes(input.ToArray());
			made?.CopyTo(output);
			return made?.Length ?? 0;
		}
		public virtual byte[] DoFinal() {
			byte[] output = new byte[GetOutputSize(0)];
			return Cut(output, DoFinal(output, 0));
		}
		public virtual byte[] DoFinal(byte[] input) => DoFinal(input, 0, input.Length);
		public virtual byte[] DoFinal(byte[] input, int inOff, int length) {
			ArgumentNullException.ThrowIfNull(input);
			byte[] output = new byte[GetOutputSize(length)];
			int made = length > 0 ? ProcessBytes(input, inOff, length, output, 0) : 0;
			return Cut(output, made + DoFinal(output, made));
		}
		public virtual int DoFinal(byte[] input, byte[] output, int outOff) => DoFinal(input, 0, input.Length, output, outOff);
		public virtual int DoFinal(byte[] input, int inOff, int length, byte[] output, int outOff) {
			int made = ProcessBytes(input, inOff, length, output, outOff);
			return made + DoFinal(output, outOff + made);
		}
		public virtual int DoFinal(Span<byte> output) {
			byte[] made = DoFinal();
			made.CopyTo(output);
			return made.Length;
		}
		public virtual int DoFinal(ReadOnlySpan<byte> input, Span<byte> output) {
			byte[] made = DoFinal(input.ToArray());
			made.CopyTo(output);
			return made.Length;
		}
	}
	public abstract partial class PbeParametersGenerator {
		public virtual ICipherParameters GenerateDerivedParameters(string algorithm, int keySize) => ParameterUtilities.CreateKeyParameter(algorithm, ((KeyParameter)GenerateDerivedParameters(keySize)).GetKey());
		public virtual ICipherParameters GenerateDerivedParameters(string algorithm, int keySize, int ivSize) {
			var both = (ParametersWithIV)GenerateDerivedParameters(keySize, ivSize);
			return new ParametersWithIV(ParameterUtilities.CreateKeyParameter(algorithm, ((KeyParameter)both.Parameters).GetKey()), both.GetIV());
		}
	}
}
// Constructors with the types that a program compiled against the C# library asks for
namespace Org.BouncyCastle.Crypto {
	public partial class BufferedBlockCipher { public BufferedBlockCipher(Modes.IBlockCipherMode cipherMode) : this((IBlockCipher)cipherMode) { } }
	public abstract partial class StreamBlockCipher { public StreamBlockCipher(Modes.IBlockCipherMode cipherMode) : this((IBlockCipher)cipherMode) { } }
}
namespace Org.BouncyCastle.Crypto.Paddings {
	public partial class PaddedBufferedBlockCipher { public PaddedBufferedBlockCipher(Modes.IBlockCipherMode cipherMode, IBlockCipherPadding padding) : this((IBlockCipher)cipherMode, padding) { } }
}
namespace Org.BouncyCastle.Crypto.Modes {
	public partial class CtsBlockCipher { public CtsBlockCipher(IBlockCipherMode cipherMode) : this((IBlockCipher)cipherMode) { } }
}
namespace Org.BouncyCastle.Crypto.Macs {
	public partial class GMac { public GMac(Modes.GcmBlockCipher cipher, int macSizeBits) : this((Modes.IGcmModeCipher)cipher, macSizeBits) { } }
}
namespace Org.BouncyCastle.Pqc.Crypto.NtruPrime {
	public partial class SNtruPrimeKemExtractor { public SNtruPrimeKemExtractor(SNtruPrimeKeyParameters privParams) : this((SNtruPrimePrivateKeyParameters)privParams) { } }
	public partial class NtruLPRimeKemExtractor { public NtruLPRimeKemExtractor(NtruLPRimeKeyParameters privParams) : this((NtruLPRimePrivateKeyParameters)privParams) { } }
}
namespace Org.BouncyCastle.Crypto.Generators {
	public partial class ECKeyPairGenerator {
		string Algorithm => name.EndsWith("KeyGen", System.StringComparison.Ordinal) ? "EC" : ECKeyParameters.VerifyAlgorithmName(name);
		void CheckGost(KeyGenerationParameters parameters) {
			if (parameters is not ECKeyGenerationParameters && Utilities.ECGost3410Utilities.IsGostAlgorithmName(Algorithm, out _))
				throw new System.ArgumentException("ECGOST3410 key generation requires ECKeyGenerationParameters", nameof(parameters));
		}
		ECDomainParameters WithGost(ECDomainParameters parameters) =>
			Utilities.ECGost3410Utilities.IsGostAlgorithmName(Algorithm, out bool gost2012) && Utilities.ECGost3410Utilities.TryGetECGost3410Parameters(gost2012, parameters, out var gost) ? gost : parameters;
		internal static ECPublicKeyParameters GetCorrespondingPublicKey(ECPrivateKeyParameters privateKey) =>
			new(privateKey.AlgorithmName, new FixedPointCombMultiplier().Multiply(privateKey.Parameters.G, privateKey.D), privateKey.Parameters);
	}
}
