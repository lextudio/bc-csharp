using System;
using System.Text;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class CrlDistPoint
    {

        /// <summary>Return an <see cref="CrlDistPoint"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlDistPoint"/>.</returns>
        public static CrlDistPoint GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlDistPoint(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
