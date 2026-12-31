namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using AsymmetricKeyParameter = Org.BouncyCastle.Crypto.AsymmetricKeyParameter;
using Ed25519 = Org.BouncyCastle.Math.EC.Rfc8032.Ed25519;
using Streams = Org.BouncyCastle.Utilities.IO.Streams;

public sealed partial class Ed25519PublicKeyParameters : AsymmetricKeyParameter {
	public static readonly int KeySize = Ed25519.PublicKeySize;

	private readonly Ed25519.PublicPoint publicPoint;

	public Ed25519PublicKeyParameters(byte[] buf) : this(Validate(buf), 0) {
	}

	public Ed25519PublicKeyParameters(byte[] buf, int off) : base(false) {
		this.publicPoint = Parse(buf, off);
	}

	public Ed25519PublicKeyParameters(System.IO.Stream input) : base(false) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] data = new byte[KeySize];
		if (KeySize != Streams.ReadFully(input_, data)) {
			throw new System.IO.EndOfStreamException("EOF encountered in middle of Ed25519 public key");
		}
		this.publicPoint = Parse(data, 0);
	}

	public Ed25519PublicKeyParameters(Ed25519.PublicPoint publicPoint) : base(false) {
		if (publicPoint == null) {
			throw new System.ArgumentNullException(null, "'publicPoint' cannot be null");
		}
		this.publicPoint = publicPoint;
	}

	public void Encode(byte[] buf, int off) {
		Ed25519.EncodePublicPoint(publicPoint, buf, off);
	}

	public byte[] Encoded {
		get {
			byte[] data = new byte[KeySize];
			Encode(data, 0);
			return data;
		}
	}

	public bool Verify(int algorithm, byte[] ctx, byte[] msg, int msgOff, int msgLen, byte[] sig, int sigOff) {
		switch (algorithm) {
		case Ed25519.Variant.Ed25519:
			{
				if (null != ctx) {
					throw new System.ArgumentException("ctx");
				}
				return Ed25519.Verify(sig, sigOff, publicPoint, msg, msgOff, msgLen);
			}
		case Ed25519.Variant.Ed25519ctx:
			{
				if (null == ctx) {
					throw new System.ArgumentNullException(null, "'ctx' cannot be null");
				}
				if (ctx.Length > 255) {
					throw new System.ArgumentException("ctx");
				}
				return Ed25519.Verify(sig, sigOff, publicPoint, ctx, msg, msgOff, msgLen);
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
				return Ed25519.VerifyPrehash(sig, sigOff, publicPoint, ctx, msg, msgOff);
			}
		default:
			{
				throw new System.ArgumentException("algorithm");
			}
		}
	}

	private static Ed25519.PublicPoint Parse(byte[] buf, int off) {
		Ed25519.PublicPoint publicPoint = Ed25519.ValidatePublicKeyPartialExport(buf, off);
		if (publicPoint == null) {
			throw new System.ArgumentException("invalid public key");
		}
		return publicPoint;
	}

	private static byte[] Validate(byte[] buf) {
		if (buf.Length != KeySize) {
			throw new System.ArgumentException("'buf' must have length " + KeySize);
		}
		return buf;
	}
}
