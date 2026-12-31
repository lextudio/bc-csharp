namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/// <summary>XMSS^MT Public Key.</summary>
public sealed partial class XmssmtPublicKeyParameters : XmssmtKeyParameters, IEncodable {
	private readonly XmssmtParameters @params;

	private readonly int oid;

	private readonly byte[] root;

	private readonly byte[] publicSeed;

	private XmssmtPublicKeyParameters(XmssmtPublicKeyParameters.Builder builder) : base(false, builder.@params.TreeDigest) {
		@params = builder.@params;
		// through the codec, which is where the encoding is: which of the two ways this builder
		// was given its fields decides where the parameter set identifier comes from and whether
		// the root and the seed are checked at n or read out at it, and that is the same rule for
		// both families - it was written out once per family here.
		XmssPublicKeyCodec fields = XmssPublicKeyCodec.Resolve(builder.publicKey, @params.TreeDigestSize, @params.ParameterSetOID, builder.root, builder.publicSeed);
		oid = fields.GetOid();
		root = fields.GetRoot();
		publicSeed = fields.GetPublicSeed();
	}

	public byte[] GetEncoded() {
		return ToByteArray();
	}

	public partial class Builder {
		/* mandatory */
		internal readonly XmssmtParameters @params;

		/* optional */
		internal byte[] root = null;

		internal byte[] publicSeed = null;

		internal byte[] publicKey = null;

		public Builder(XmssmtParameters @params) {
			if (@params == null) {
				throw new System.ArgumentNullException(null, "params == null");
			}
			this.@params = @params;
		}

		public virtual XmssmtPublicKeyParameters.Builder WithRoot(byte[] val) {
			root = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPublicKeyParameters.Builder WithPublicSeed(byte[] val) {
			publicSeed = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPublicKeyParameters.Builder WithPublicKey(byte[] val) {
			publicKey = Arrays.Clone(val);
			return this;
		}

		public virtual XmssmtPublicKeyParameters Build() {
			return new XmssmtPublicKeyParameters(this);
		}
	}

	/// <remarks>Deprecated. use getEncoded() - this method will become private.</remarks>
	public byte[] ToByteArray() {
		return XmssPublicKeyCodec.Encode(oid, root, publicSeed);
	}

	public byte[] Root {
		get {
			return Arrays.Clone(root);
		}
	}

	public byte[] PublicSeed {
		get {
			return Arrays.Clone(publicSeed);
		}
	}

	public XmssmtParameters Parameters {
		get {
			return @params;
		}
	}
}
