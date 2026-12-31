namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using SecureRandom = Org.BouncyCastle.Security.SecureRandom;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public sealed partial class Ed25519PrivateKeyParameters : AsymmetricKeyParameter, Destroyable {
	public static readonly int KeySize = Ed25519.SecretKeySize;

	public static readonly int SignatureSize = Ed25519.SignatureSize;

	private readonly byte[] data = new byte[KeySize];

	private Ed25519PublicKeyParameters cachedPublicKey;

	private volatile bool destroyed;

	public Ed25519PrivateKeyParameters(SecureRandom random) : base(true) {
		Ed25519.GeneratePrivateKey(random, data);
	}

	public Ed25519PrivateKeyParameters(byte[] buf) : this(Validate(buf), 0) {
	}

	public Ed25519PrivateKeyParameters(byte[] buf, int off) : base(true) {
		JavaSystem.Arraycopy(buf, off, data, 0, KeySize);
	}

	public Ed25519PrivateKeyParameters(System.IO.Stream input) : base(true) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		if (KeySize != Streams.ReadFully(input_, data)) {
			throw new System.IO.EndOfStreamException("EOF encountered in middle of Ed25519 private key");
		}
	}

	public void Encode(byte[] buf, int off) {
		JavaSystem.Arraycopy(data, 0, buf, off, KeySize);
		// checked after the copy, so a destroy() during the copy is caught; wipe whatever was copied.
		if (destroyed) {
			Arrays.Fill(buf, off, off + KeySize, unchecked((byte)(0)));
			throw new System.InvalidOperationException("key destroyed");
		}
	}

	public byte[] Encoded {
		get {
			byte[] rv = Arrays.Clone(data);
			CheckNotDestroyed();
			return rv;
		}
	}

	public Ed25519PublicKeyParameters GeneratePublicKey() {
		lock (data) {
			if (null == cachedPublicKey) {
				CheckNotDestroyed();
				cachedPublicKey = new Ed25519PublicKeyParameters(Ed25519.GeneratePublicKey(data, 0));
			}
			return cachedPublicKey;
		}
	}

	/// <remarks>Deprecated. use overload that doesn't take a public key</remarks>
	public void Sign(int algorithm, Ed25519PublicKeyParameters publicKey, byte[] ctx, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff) {
		Sign(algorithm, ctx, msg, msgOff, msgLen, sig, sigOff);
	}

	public void Sign(int algorithm, byte[] ctx, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff) {
		CheckNotDestroyed();
		Ed25519PublicKeyParameters publicKey = GeneratePublicKey();
		byte[] pk = new byte[Ed25519.PublicKeySize];
		publicKey.Encode(pk, 0);
		switch (algorithm) {
		case Ed25519.Variant.Ed25519:
			{
				if (null != ctx) {
					throw new System.ArgumentException("ctx");
				}
				Ed25519.Sign(data, 0, pk, 0, msg, msgOff, msgLen, sig, sigOff);
				break;
			}
		case Ed25519.Variant.Ed25519ctx:
			{
				if (null == ctx) {
					throw new System.ArgumentNullException(null, "'ctx' cannot be null");
				}
				if (ctx.Length > 255) {
					throw new System.ArgumentException("ctx");
				}
				Ed25519.Sign(data, 0, pk, 0, ctx, msg, msgOff, msgLen, sig, sigOff);
				break;
			}
		case Ed25519.Variant.Ed25519ph:
			{
				if (null == ctx) {
					throw new System.ArgumentNullException(null, "'ctx' cannot be null");
				}
				if (ctx.Length > 255) {
					throw new System.ArgumentException("ctx");
				}
				if (Ed25519.PrehashSize != msgLen) {
					throw new System.ArgumentException("msgLen");
				}
				Ed25519.SignPrehash(data, 0, pk, 0, ctx, msg, msgOff, sig, sigOff);
				break;
			}
		default:
			{
				throw new System.ArgumentException("algorithm");
			}
		}
	}

	/// <summary>
	/// Zeroize the private key. The public key is derived first, so <see cref="Ed25519PrivateKeyParameters.GeneratePublicKey"/> keeps
	/// working afterwards; the methods using the private key throw <c>IllegalStateException</c>.
	/// </summary>
	public void Destroy() {
		lock (data) {
			if (!destroyed) {
				GeneratePublicKey();
				destroyed = true;
				Arrays.Fill(data, unchecked((byte)(0)));
			}
		}
	}

	public bool IsDestroyed() {
		return destroyed;
	}

	private void CheckNotDestroyed() {
		if (destroyed) {
			throw new System.InvalidOperationException("key destroyed");
		}
	}

	private static byte[] Validate(byte[] buf) {
		if (buf.Length != KeySize) {
			throw new System.ArgumentException("'buf' must have length " + KeySize);
		}
		return buf;
	}
}
