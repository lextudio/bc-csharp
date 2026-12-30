using System;
using System.Text;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class RoleSyntax
    {

        /// <summary>Return an <see cref="RoleSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RoleSyntax"/>.</returns>
        public static RoleSyntax GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RoleSyntax(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="RoleSyntax"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RoleSyntax"/>.</returns>
        public static RoleSyntax GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RoleSyntax(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
