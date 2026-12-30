using System;

namespace Org.BouncyCastle.Asn1.X509.Qualified
{
    partial class QCStatement
    {

        /// <summary>Return an <see cref="QCStatement"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="QCStatement"/>.</returns>
        public static QCStatement GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new QCStatement(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="QCStatement"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="QCStatement"/>.</returns>
        public static QCStatement GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new QCStatement(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
