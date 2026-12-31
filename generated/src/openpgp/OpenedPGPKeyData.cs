namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using IPublicKeyAlgorithmTags = Org.BouncyCastle.Bcpg.IPublicKeyAlgorithmTags;
using SExprParser = Org.BouncyCastle.Gpg.SExprParser;
using SExpression = Org.BouncyCastle.Gpg.SExpression;
using SecretKeyPacket = Org.BouncyCastle.Bcpg.SecretKeyPacket;

/// <summary>Wraps PGP key headers and pgp key SExpression</summary>
public partial class OpenedPgpKeyData {
	private readonly List<PgpExtendedKeyHeader> headerList;

	private readonly SExpression keyExpression;

	public OpenedPgpKeyData(List<PgpExtendedKeyHeader> headerList, SExpression keyExpression) {
		this.headerList = Collections.UnmodifiableList(headerList);
		this.keyExpression = keyExpression;
	}

	public virtual List<PgpExtendedKeyHeader> HeaderList {
		get {
			return headerList;
		}
	}

	public virtual SExpression KeyExpression {
		get {
			return keyExpression;
		}
	}

	public static OpenedPgpKeyData.Builder DoBuilder() {
		return new OpenedPgpKeyData.Builder();
	}

	public virtual string KeyType {
		get {
			return null;
		}
	}

	public virtual ExtendedPgpSecretKey GetKeyData(PgpPublicKey publicKey, IPgpDigestCalculatorProvider digestCalculatorProvider, IPbeProtectionRemoverFactory keyProtectionRemoverFactory, IKeyFingerPrintCalculator fingerPrintCalculator, int maxDepth) {
		int type = SExprParser.GetProtectionType(keyExpression.GetString(0));
		ArrayList<PgpExtendedKeyAttribute> attributeList = new ArrayList<PgpExtendedKeyAttribute>();
		if (type == SExprParser.IProtectionFormatTypeTags.PrivateKey || type == SExprParser.IProtectionFormatTypeTags.ProtectedPrivateKey || type == SExprParser.IProtectionFormatTypeTags.ShadowedPrivateKey) {
			SExpression expression = KeyExpression.GetExpression(1);
			string keyType = expression.GetString(0);
			IPublicKeyAlgorithmTags[] secretKey = SExprParser.GetPGPSecretKey(keyProtectionRemoverFactory, fingerPrintCalculator, publicKey, maxDepth, type, expression, keyType, digestCalculatorProvider);
			if (keyType.Equals("rsa")) {
				for (Iterator<object> it = expression.FilterOut(new string[] { "rsa", "e", "n", "d", "p", "q", "u", "protected" }).Values.Iterator(); it.HasNext(); ) {
					object o = it.Next();
					if (o is SExpression) {
						attributeList.Add(((SExpression)o).ToAttribute());
					}
					else {
						attributeList.Add(PgpExtendedKeyAttribute.DoBuilder().AddAttribute(o).Build());
					}
				}
			}
			return new ExtendedPgpSecretKey(headerList, attributeList, (SecretKeyPacket)secretKey[0], (PgpPublicKey)secretKey[1]);
		}
		return null;
	}

	public partial class Builder {
		internal List<PgpExtendedKeyHeader> headerList = new ArrayList<PgpExtendedKeyHeader>();

		internal SExpression keyExpression;

		public virtual OpenedPgpKeyData.Builder SetHeaderList(List<PgpExtendedKeyHeader> headerList) {
			this.headerList = headerList;
			return this;
		}

		public virtual OpenedPgpKeyData.Builder SetKeyExpression(SExpression keyExpression) {
			this.keyExpression = keyExpression;
			return this;
		}

		public virtual OpenedPgpKeyData Build() {
			return new OpenedPgpKeyData(headerList, keyExpression);
		}

		public virtual void Add(PgpExtendedKeyHeader pgpExtendedKeyHeader) {
			headerList.Add(pgpExtendedKeyHeader);
		}
	}
}
