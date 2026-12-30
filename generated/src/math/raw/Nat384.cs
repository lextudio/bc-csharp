namespace Org.BouncyCastle.Math.Raw;

using Org.BouncyCastle.Sharpen;

public abstract partial class Nat384 {
	public static void Mul(uint[] x, uint[] y, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] y_ = ((int[])(object)y);
		int[] zz_ = ((int[])(object)zz);
		Nat192.Mul((uint[])(object)(x_), (uint[])(object)(y_), (uint[])(object)(zz_));
		Nat192.Mul((uint[])(object)(x_), 6, (uint[])(object)(y_), 6, (uint[])(object)(zz_), 12);
		int c18 = unchecked((int)(Nat192.AddToEachOther((uint[])(object)(zz_), 6, (uint[])(object)(zz_), 12)));
		int c12 = c18 + unchecked((int)(Nat192.AddTo((uint[])(object)(zz_), 0, (uint[])(object)(zz_), 6, unchecked((uint)(0)))));
		c18 += unchecked((int)(Nat192.AddTo((uint[])(object)(zz_), 18, (uint[])(object)(zz_), 12, unchecked((uint)(c12)))));
		int[] dx = ((int[])(object)Nat192.Create());
		int[] dy = ((int[])(object)Nat192.Create());
		bool neg = Nat192.Diff((uint[])(object)(x_), 6, (uint[])(object)(x_), 0, (uint[])(object)(dx), 0) != Nat192.Diff((uint[])(object)(y_), 6, (uint[])(object)(y_), 0, (uint[])(object)(dy), 0);
		int[] tt = ((int[])(object)Nat192.CreateExt());
		Nat192.Mul((uint[])(object)(dx), (uint[])(object)(dy), (uint[])(object)(tt));
		c18 += neg ? unchecked((int)(Nat.AddTo(12, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 6))) : Nat.SubFrom(12, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 6);
		Nat.AddWordAt(24, unchecked((uint)(c18)), (uint[])(object)(zz_), 18);
	}

	public static void Square(uint[] x, uint[] zz) {
		int[] x_ = ((int[])(object)x);
		int[] zz_ = ((int[])(object)zz);
		Nat192.Square((uint[])(object)(x_), (uint[])(object)(zz_));
		Nat192.Square((uint[])(object)(x_), 6, (uint[])(object)(zz_), 12);
		int c18 = unchecked((int)(Nat192.AddToEachOther((uint[])(object)(zz_), 6, (uint[])(object)(zz_), 12)));
		int c12 = c18 + unchecked((int)(Nat192.AddTo((uint[])(object)(zz_), 0, (uint[])(object)(zz_), 6, unchecked((uint)(0)))));
		c18 += unchecked((int)(Nat192.AddTo((uint[])(object)(zz_), 18, (uint[])(object)(zz_), 12, unchecked((uint)(c12)))));
		int[] dx = ((int[])(object)Nat192.Create());
		Nat192.Diff((uint[])(object)(x_), 6, (uint[])(object)(x_), 0, (uint[])(object)(dx), 0);
		int[] tt = ((int[])(object)Nat192.CreateExt());
		Nat192.Square((uint[])(object)(dx), (uint[])(object)(tt));
		c18 += Nat.SubFrom(12, (uint[])(object)(tt), 0, (uint[])(object)(zz_), 6);
		Nat.AddWordAt(24, unchecked((uint)(c18)), (uint[])(object)(zz_), 18);
	}
}
