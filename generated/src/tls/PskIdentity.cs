namespace Org.BouncyCastle.Tls;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;

public partial class PskIdentity {
	protected byte[] identity;

	protected long obfuscatedTicketAge;

	public PskIdentity(byte[] identity, long obfuscatedTicketAge) {
		if (null == identity) {
			throw new System.ArgumentException("'identity' cannot be null");
		}
		if (identity.Length < 1 || !TlsUtilities.IsValidUint16(identity.Length)) {
			throw new System.ArgumentException("'identity' should have length from 1 to 65535");
		}
		if (!TlsUtilities.IsValidUint32(obfuscatedTicketAge)) {
			throw new System.ArgumentException("'obfuscatedTicketAge' should be a uint32");
		}
		this.identity = identity;
		this.obfuscatedTicketAge = obfuscatedTicketAge;
	}

	public virtual int EncodedLength {
		get {
			return 6 + identity.Length;
		}
	}

	public virtual byte[] Identity {
		get {
			return identity;
		}
	}

	public virtual long ObfuscatedTicketAge {
		get {
			return obfuscatedTicketAge;
		}
	}

	public virtual void Encode(System.IO.Stream output) {
		OutputStream output_ = Org.BouncyCastle.Sharpen.OutputStream.From(output);
		TlsUtilities.WriteOpaque16(identity, output_);
		TlsUtilities.WriteUint32(obfuscatedTicketAge, output_);
	}

	public static PskIdentity Parse(System.IO.Stream input) {
		InputStream input_ = Org.BouncyCastle.Sharpen.InputStream.From(input);
		byte[] identity = TlsUtilities.ReadOpaque16(input_, 1);
		long obfuscatedTicketAge = TlsUtilities.ReadUint32(input_);
		return new PskIdentity(identity, obfuscatedTicketAge);
	}

	public override bool Equals(object obj) {
		if (!(obj is PskIdentity)) {
			return false;
		}
		PskIdentity that = (PskIdentity)obj;
		return this.obfuscatedTicketAge == that.obfuscatedTicketAge && Arrays.ConstantTimeAreEqual(this.identity, that.identity);
	}

	public override int GetHashCode() {
		return Arrays.HashCode(identity) ^ (int)obfuscatedTicketAge ^ (int)(obfuscatedTicketAge >>> 32);
	}
}
