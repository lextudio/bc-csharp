namespace Org.BouncyCastle.Pqc.Crypto.Picnic;

using Org.BouncyCastle.Sharpen;

public partial class KMatricesWithPointer : KMatrices {
	private int matrixPointer;

	public KMatricesWithPointer(KMatrices m) : base(m.Nmatrices, m.Rows, m.Columns, (uint[])(object)(((int[])(object)m.Data))) {
		this.matrixPointer = 0;
	}

	public virtual int MatrixPointer {
		get {
			return matrixPointer;
		}
		set {
			this.matrixPointer = value;
		}
	}
}
