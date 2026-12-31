namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;

public partial class PgpExtendedKeyHeader {
	private readonly string name;

	private readonly string value;

	public PgpExtendedKeyHeader(string name, string value) {
		this.name = name;
		this.value = value;
	}

	public virtual string Name {
		get {
			return name;
		}
	}

	public virtual string Value {
		get {
			return value;
		}
	}
}
