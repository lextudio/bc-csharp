namespace Org.BouncyCastle.Pqc.Crypto.Crystals.Dilithium;

using Org.BouncyCastle.Sharpen;
using AesEngine = Org.BouncyCastle.Crypto.Engines.AesEngine;
using IStreamCipher = Org.BouncyCastle.Crypto.IStreamCipher;
using KeyParameter = Org.BouncyCastle.Crypto.Parameters.KeyParameter;
using ParametersWithIV = Org.BouncyCastle.Crypto.Parameters.ParametersWithIV;
using ShakeDigest = Org.BouncyCastle.Crypto.Digests.ShakeDigest;
using SicBlockCipher = Org.BouncyCastle.Crypto.Modes.SicBlockCipher;

public abstract partial class Symmetric {
	internal readonly int Stream128BlockBytes;

	internal readonly int Stream256BlockBytes;

	internal Symmetric(int stream128, int stream256) {
		this.Stream128BlockBytes = stream128;
		this.Stream256BlockBytes = stream256;
	}

	internal abstract void Stream128Init(byte[] seed, ushort nonce);

	internal abstract void Stream256Init(byte[] seed, ushort nonce);

	internal abstract void Stream128SqueezeBlocks(byte[] output, int offset, int size);

	internal abstract void Stream256SqueezeBlocks(byte[] output, int offset, int size);

	/// <remarks>Deprecated. obsolete to be removed</remarks>
	internal partial class AesSymmetric : Symmetric {
		internal readonly IStreamCipher cipher;

		internal AesSymmetric() : base(64, 64) {
			cipher = SicBlockCipher.NewInstance(AesEngine.NewInstance());
		}

		internal void Aes128(byte[] @out, int offset, int size) {
			byte[] buf = new byte[size];
			// TODO: there might be a more efficient way of doing this...
			cipher.ProcessBytes(buf, 0, size, @out, offset);
		}

		internal void StreamInit(byte[] key, ushort nonce) {
			short nonce_ = unchecked((short)(nonce));
			byte[] expnonce = new byte[12];
			expnonce[0] = (byte)nonce_;
			expnonce[1] = (byte)(nonce_ >> 8);
			ParametersWithIV kp = new ParametersWithIV(new KeyParameter(key, 0, 32), expnonce);
			cipher.Init(true, kp);
		}

		internal override void Stream128Init(byte[] seed, ushort nonce) {
			short nonce_ = unchecked((short)(nonce));
			StreamInit(seed, unchecked((ushort)(nonce_)));
		}

		internal override void Stream256Init(byte[] seed, ushort nonce) {
			short nonce_ = unchecked((short)(nonce));
			StreamInit(seed, unchecked((ushort)(nonce_)));
		}

		internal override void Stream128SqueezeBlocks(byte[] output, int offset, int size) {
			Aes128(output, offset, size);
		}

		internal override void Stream256SqueezeBlocks(byte[] output, int offset, int size) {
			Aes128(output, offset, size);
		}
	}

	internal partial class ShakeSymmetric : Symmetric {
		internal readonly ShakeDigest digest128;

		internal readonly ShakeDigest digest256;

		internal ShakeSymmetric() : base(168, 136) {
			digest128 = new ShakeDigest(128);
			digest256 = new ShakeDigest(256);
		}

		internal void StreamInit(ShakeDigest digest, byte[] seed, ushort nonce) {
			short nonce_ = unchecked((short)(nonce));
			digest.Reset();
			// byte[] temp = new byte[seed.length + 2];
			// System.arraycopy(seed, 0, temp, 0, seed.length);
			// temp[seed.length] = (byte) nonce;
			// temp[seed.length] = (byte) (nonce >> 8);
			byte[] temp = new byte[2];
			// System.arraycopy(seed, 0, temp, 0, seed.length);
			temp[0] = (byte)nonce_;
			temp[1] = (byte)(nonce_ >> 8);
			digest.BlockUpdate(seed, 0, seed.Length);
			digest.BlockUpdate(temp, 0, temp.Length);
		}

		internal override void Stream128Init(byte[] seed, ushort nonce) {
			short nonce_ = unchecked((short)(nonce));
			StreamInit(digest128, seed, unchecked((ushort)(nonce_)));
		}

		internal override void Stream256Init(byte[] seed, ushort nonce) {
			short nonce_ = unchecked((short)(nonce));
			StreamInit(digest256, seed, unchecked((ushort)(nonce_)));
		}

		internal override void Stream128SqueezeBlocks(byte[] output, int offset, int size) {
			digest128.Output(output, offset, size);
		}

		internal override void Stream256SqueezeBlocks(byte[] output, int offset, int size) {
			digest256.Output(output, offset, size);
		}
	}
}
