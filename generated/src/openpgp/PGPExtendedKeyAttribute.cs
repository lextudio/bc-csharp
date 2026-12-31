namespace Org.BouncyCastle.Bcpg.OpenPgp;

using Org.BouncyCastle.Sharpen;
using SExpression = Org.BouncyCastle.Gpg.SExpression;

public partial class PgpExtendedKeyAttribute {
	private readonly List<object> values;

	public virtual List<object> Values {
		get {
			return values;
		}
	}

	private PgpExtendedKeyAttribute(List<object> values) {
		this.values = values;
	}

	public static PgpExtendedKeyAttribute.Builder DoBuilder() {
		return new PgpExtendedKeyAttribute.Builder();
	}

	public partial class Builder {
		internal ArrayList<object> values = new ArrayList<object>();

		public virtual PgpExtendedKeyAttribute.Builder AddAttribute(object value) {
			if (value is string || value is SExpression.QuotedString) {
				this.values.Add(value.ToString());
			}
			else if (value is byte[]) {
				this.values.Add(value);
			}
			else if (value is SExpression) {
				PgpExtendedKeyAttribute.Builder b = new PgpExtendedKeyAttribute.Builder();
				for (Iterator<object> it = ((SExpression)value).Values.Iterator(); it.HasNext(); ) {
					b.AddAttribute(it.Next());
				}
				this.values.Add(b.Build());
			}
			else {
				throw new System.ArgumentException("expected either string or SExpression object.");
			}
			return this;
		}

		public virtual PgpExtendedKeyAttribute Build() {
			return new PgpExtendedKeyAttribute(Collections.UnmodifiableList(values));
		}
	}
}
