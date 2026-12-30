namespace Org.BouncyCastle.Asn1.X509;

using Org.BouncyCastle.Sharpen;

public partial class GeneralNamesBuilder {
	private Vector<object> names = new Vector<object>();

	public virtual GeneralNamesBuilder AddNames(GeneralNames names) {
		GeneralName[] n = names.GetNames();
		for (int i = 0; i != n.Length; i++) {
			this.names.AddElement(n[i]);
		}
		return this;
	}

	public virtual GeneralNamesBuilder AddName(GeneralName name) {
		names.AddElement(name);
		return this;
	}

	public virtual GeneralNames Build() {
		GeneralName[] tmp = new GeneralName[names.Size()];
		for (int i = 0; i != tmp.Length; i++) {
			tmp[i] = (GeneralName)names.ElementAt(i);
		}
		return new GeneralNames(tmp);
	}
}
