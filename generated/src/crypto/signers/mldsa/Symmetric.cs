namespace Org.BouncyCastle.Crypto.Signers.MLDsa;

using Org.BouncyCastle.Sharpen;
using CryptoServicePurpose = Org.BouncyCastle.Crypto.CryptoServicePurpose;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;

public abstract partial class Symmetric {
	internal readonly int stream128BlockBytes;

	internal readonly int stream256BlockBytes;

	internal Symmetric(int stream128, int stream256) {
		this.stream128BlockBytes = stream128;
		this.stream256BlockBytes = stream256;
	}

	internal abstract void Stream128init(byte[] seed, short nonce);

	internal abstract void Stream256init(byte[] seed, short nonce);

	internal abstract void Stream128squeezeBlocks(byte[] output, int offset, int size);

	internal abstract void Stream256squeezeBlocks(byte[] output, int offset, int size);

	/// <summary>Clear the state of the 256 stream, which <c>stream256init</c> seeds with a secret.</summary>
	internal abstract void Stream256reset();

	internal partial class ShakeSymmetric : Symmetric {
		internal readonly ShakeDigest digest128;

		internal readonly ShakeDigest digest256;

		internal ShakeSymmetric() : base(168, 136) {
			digest128 = new ShakeDigest(128, CryptoServicePurpose.Internal);
			digest256 = new ShakeDigest(256, CryptoServicePurpose.Internal);
		}

		internal void StreamInit(ShakeDigest digest, byte[] seed, short nonce) {
			digest.Reset();
			// byte[] temp = new byte[seed.length + 2];
			// System.arraycopy(seed, 0, temp, 0, seed.length);
			// temp[seed.length] = (byte) nonce;
			// temp[seed.length] = (byte) (nonce >> 8);
			byte[] temp = new byte[2];
			// System.arraycopy(seed, 0, temp, 0, seed.length);
			temp[0] = (byte)nonce;
			temp[1] = (byte)(nonce >> 8);
			digest.BlockUpdate(seed, 0, seed.Length);
			digest.BlockUpdate(temp, 0, temp.Length);
		}

		internal override void Stream128init(byte[] seed, short nonce) {
			StreamInit(digest128, seed, nonce);
		}

		internal override void Stream256init(byte[] seed, short nonce) {
			StreamInit(digest256, seed, nonce);
		}

		internal override void Stream128squeezeBlocks(byte[] output, int offset, int size) {
			digest128.Output(output, offset, size);
		}

		internal override void Stream256squeezeBlocks(byte[] output, int offset, int size) {
			digest256.Output(output, offset, size);
		}

		internal override void Stream256reset() {
			digest256.Reset();
		}
	}
}
