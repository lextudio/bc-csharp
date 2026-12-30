using System;
using System.Collections.Generic;
using System.Text;

using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Math.EC
{
    partial class ECPoint
    {

        /// <summary>Return the encoded.</summary>
        public virtual byte[] GetEncoded() => GetEncoded(false);

        private class ValidityCallback
            : IPreCompCallback
        {
            private readonly ECPoint m_outer;
            private readonly bool m_decompressed, m_checkOrder;

            internal ValidityCallback(ECPoint outer, bool decompressed, bool checkOrder)
            {
                m_outer = outer;
                m_decompressed = decompressed;
                m_checkOrder = checkOrder;
            }

            public PreCompInfo Precompute(PreCompInfo existing)
            {
                ValidityPreCompInfo info = existing as ValidityPreCompInfo ?? new ValidityPreCompInfo();

                if (info.HasFailed())
                    return info;

                if (!info.HasCurveEquationPassed())
                {
                    if (!m_decompressed && !m_outer.SatisfiesCurveEquation())
                    {
                        info.ReportFailed();
                        return info;
                    }
                    info.ReportCurveEquationPassed();
                }
                if (m_checkOrder && !info.HasOrderPassed())
                {
                    if (!m_outer.SatisfiesOrder())
                    {
                        info.ReportFailed();
                        return info;
                    }
                    info.ReportOrderPassed();
                }
                return info;
            }
        }
    }

    /// <summary>Base class for elliptic curve points.</summary>
    public abstract class ECPointBase
        : ECPoint
    {
        /// <summary>Create a new <see cref="ECPointBase"/>.</summary>
        /// <param name="curve">The curve.</param>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        protected internal ECPointBase(ECCurve curve, ECFieldElement x, ECFieldElement y)
            : base(curve, x, y)
        {
        }

        /// <summary>Create a new <see cref="ECPointBase"/>.</summary>
        /// <param name="curve">The curve.</param>
        /// <param name="x">The first operand.</param>
        /// <param name="y">The second operand.</param>
        /// <param name="zs">The zs.</param>
        protected internal ECPointBase(ECCurve curve, ECFieldElement x, ECFieldElement y, ECFieldElement[] zs)
            : base(curve, x, y, zs)
        {
        }

        /**
         * return the field element encoded with point compression. (S 4.3.6)
         */
        public override byte[] GetEncoded(bool compressed)
        {
            if (IsInfinity)
                return new byte[1];

            int encodedLength = GetEncodedLength(compressed);
            byte[] buf = new byte[encodedLength];
            EncodeTo(compressed, buf, 0);
            return buf;
        }

        /// <inheritdoc/>
        public override int GetEncodedLength(bool compressed)
        {
            if (IsInfinity)
                return 1;

            if (compressed)
                return 1 + XCoord.GetEncodedLength();

            return 1 + XCoord.GetEncodedLength() + YCoord.GetEncodedLength();
        }

        /// <inheritdoc/>
        public override void EncodeTo(bool compressed, byte[] buf, int off)
        {
            EncodeTo(compressed, buf.AsSpan(off));
        }

        /// <inheritdoc/>
        public override void EncodeTo(bool compressed, Span<byte> buf)
        {
            if (IsInfinity)
            {
                buf[0] = 0x00;
                return;
            }

            ECPoint normed = Normalize();
            ECFieldElement X = normed.XCoord, Y = normed.YCoord;

            if (compressed)
            {
                buf[0] = (byte)(normed.CompressionYTilde ? 0x03 : 0x02);
                X.EncodeTo(buf[1..]);
                return;
            }

            buf[0] = 0x04;
            X.EncodeTo(buf[1..]);
            Y.EncodeTo(buf[(1 + X.GetEncodedLength())..]);
        }

        /// <summary>Multiplies this <see cref="ECPoint"/> by the given scalar.</summary>
        public override ECPoint Multiply(BigInteger k) => Curve.GetMultiplier().Multiply(this, k);
    }
}
