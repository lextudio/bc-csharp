namespace Org.BouncyCastle.Bcpg;

using Org.BouncyCastle.Sharpen;
using Asn1Object = Org.BouncyCastle.Asn1.Asn1Object;
using BigInteger = Org.BouncyCastle.Math.BigInteger;
using DerObjectIdentifier = Org.BouncyCastle.Asn1.DerObjectIdentifier;
using ECPoint = Org.BouncyCastle.Math.EC.ECPoint;

/*
 * Base class for an EC Public Key.
 * For subclasses, see {@link ECDHPublicBCPGKey}, {@link ECDSAPublicBCPGKey} or {@link EdDSAPublicBCPGKey}.
 */
public abstract partial class ECPublicBcpgKey : BcpgObject, IBcpgKey {
	internal DerObjectIdentifier oid;

	internal BigInteger point;

	/*
	 * @param in the stream to read the packet from.
	 */
	protected ECPublicBcpgKey(BcpgInputStream @in) {
		this.oid = DerObjectIdentifier.GetInstance(Asn1Object.FromByteArray(ReadBytesOfEncodedLength(@in)));
		this.point = (new MPInteger(@in)).Value;
	}

	protected ECPublicBcpgKey(DerObjectIdentifier oid, ECPoint point) {
		this.point = new BigInteger(1, point.GetEncoded(false));
		this.oid = oid;
	}

	protected ECPublicBcpgKey(DerObjectIdentifier oid, BigInteger encodedPoint) {
		this.point = encodedPoint;
		this.oid = oid;
	}

	/*
	 * return "PGP"
	 *
	 * @see org.bouncycastle.bcpg.BCPGKey#getFormat()
	 */
	public virtual string Format {
		get {
			return "PGP";
		}
	}

	/*
	 * return the standard PGP encoding of the key.
	 *
	 * @see org.bouncycastle.bcpg.BCPGKey#getEncoded()
	 */
	public override byte[] GetEncoded() {
		return BcpgOutputStream.GetEncodedOrNull(this);
	}

	public override void Encode(BcpgOutputStream @out) {
		byte[] oid = this.oid.GetEncoded();
		@out.Write(oid, 1, oid.Length - 1);
		MPInteger point = new MPInteger(this.point);
		@out.WriteObject(point);
	}

	/*
	 * @return point
	 */
	public virtual BigInteger EncodedPoint {
		get {
			return point;
		}
	}

	/*
	 * @return oid
	 */
	public virtual DerObjectIdentifier CurveOid {
		get {
			return oid;
		}
	}

	protected static byte[] ReadBytesOfEncodedLength(BcpgInputStream @in) {
		int length = @in.Read();
		if (length < 0) {
			throw new System.IO.IOException("unexpected end-of-stream");
		}
		if (length == 0 || length == 0xFF) {
			throw new System.IO.IOException("future extensions not yet implemented");
		}
		if (length > 127) {
			throw new System.IO.IOException("unsupported OID");
		}
		byte[] buffer = new byte[length + 2];
		@in.ReadFully(buffer, 2, buffer.Length - 2);
		buffer[0] = unchecked((byte)(0x06));
		buffer[1] = (byte)length;
		return buffer;
	}
}
