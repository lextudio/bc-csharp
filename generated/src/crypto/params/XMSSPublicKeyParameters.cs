namespace Org.BouncyCastle.Crypto.Parameters;

using Org.BouncyCastle.Sharpen;
using Arrays = Org.BouncyCastle.Utilities.Arrays;
using IEncodable = Org.BouncyCastle.Utilities.IEncodable;

/// <summary>XMSS Public Key.</summary>
public sealed partial class XmssPublicKeyParameters : XmssKeyParameters, IEncodable {
	/// <summary>XMSS parameters object.</summary>
	private readonly XmssParameters @params;

	private readonly int oid;

	private readonly byte[] root;

	private readonly byte[] publicSeed;

	private XmssPublicKeyParameters(XmssPublicKeyParameters.Builder builder) : base(false, builder.@params.TreeDigest) {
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
		internal readonly XmssParameters @params;

		/* optional */
		internal byte[] root = null;

		internal byte[] publicSeed = null;

		internal byte[] publicKey = null;

		public Builder(XmssParameters @params) {
			if (@params == null) {
				throw new System.ArgumentNullException(null, "params == null");
			}
			this.@params = @params;
		}

		public virtual XmssPublicKeyParameters.Builder WithRoot(byte[] val) {
			root = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPublicKeyParameters.Builder WithPublicSeed(byte[] val) {
			publicSeed = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPublicKeyParameters.Builder WithPublicKey(byte[] val) {
			publicKey = Arrays.Clone(val);
			return this;
		}

		public virtual XmssPublicKeyParameters Build() {
			return new XmssPublicKeyParameters(this);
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

	public XmssParameters Parameters {
		get {
			return @params;
		}
	}
}
