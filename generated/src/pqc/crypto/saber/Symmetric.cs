namespace Org.BouncyCastle.Pqc.Crypto.Saber;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using IXof = Org.BouncyCastle.Crypto.IXof;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using Sha256Digest = Org.BouncyCastle.Crypto.Digests.Sha256Digest;
using Sha3Digest = Org.BouncyCastle.Crypto.Digests.Sha3Digest;
using Sha512Digest = Org.BouncyCastle.Crypto.Digests.Sha512Digest;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using SicBlockCipher = Org.BouncyCastle.Crypto.Modes.SicBlockCipher;

public abstract partial class Symmetric {
	internal abstract void Hash_h(byte[] @out, byte[] @in, int outOffset);

	internal abstract void Hash_g(byte[] @out, byte[] @in);

	internal abstract void Prf(byte[] @out, byte[] @in, int inLen, int outLen);

	internal partial class ShakeSymmetric : Symmetric {
		internal readonly Sha3Digest sha3Digest256;

		internal readonly Sha3Digest sha3Digest512;

		internal readonly IXof shakeDigest;

		internal ShakeSymmetric() {
			shakeDigest = new ShakeDigest(128);
			sha3Digest256 = new Sha3Digest(256);
			sha3Digest512 = new Sha3Digest(512);
		}

		internal override void Hash_h(byte[] @out, byte[] @in, int outOffset) {
			sha3Digest256.BlockUpdate(@in, 0, @in.Length);
			sha3Digest256.DoFinal(@out, outOffset);
		}

		internal override void Hash_g(byte[] @out, byte[] @in) {
			sha3Digest512.BlockUpdate(@in, 0, @in.Length);
			sha3Digest512.DoFinal(@out, 0);
		}

		internal override void Prf(byte[] @out, byte[] @in, int inLen, int outLen) {
			shakeDigest.Reset();
			shakeDigest.BlockUpdate(@in, 0, inLen);
			shakeDigest.OutputFinal(@out, 0, outLen);
		}
	}

	internal partial class AesSymmetric : Symmetric {
		internal readonly Sha256Digest sha256Digest;

		internal readonly Sha512Digest sha512Digest;

		internal readonly IStreamCipher cipher;

		internal AesSymmetric() {
			sha256Digest = new Sha256Digest();
			sha512Digest = new Sha512Digest();
			this.cipher = SicBlockCipher.NewInstance(AesEngine.NewInstance());
		}

		internal override void Hash_h(byte[] @out, byte[] @in, int outOffset) {
			sha256Digest.BlockUpdate(@in, 0, @in.Length);
			sha256Digest.DoFinal(@out, outOffset);
		}

		internal override void Hash_g(byte[] @out, byte[] @in) {
			sha512Digest.BlockUpdate(@in, 0, @in.Length);
			sha512Digest.DoFinal(@out, 0);
		}

		internal override void Prf(byte[] @out, byte[] @in, int inLen, int outLen) {
			ParametersWithIV kp = new ParametersWithIV(new KeyParameter(@in, 0, inLen), new byte[16]);
			cipher.Init(true, kp);
			byte[] buf = new byte[outLen];
			// TODO: there might be a more efficient way of doing this...
			cipher.ProcessBytes(buf, 0, outLen, @out, 0);
		}
	}
}
