#!/usr/bin/env python3
"""
Script de teste para SentinelScope Enhanced
Demonstra funcionalidade dos novos módulos
"""

import asyncio
import sys
import logging
from pathlib import Path

# Adicionar packages ao path
sys.path.insert(0, str(Path(__file__).parent / 'packages'))

from core.enhanced_scanner import EnhancedScanner

# Configurar logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)

logger = logging.getLogger(__name__)


async def main():
    """Função principal"""
    
    # URL de teste
    target = "https://juridia.acnosystem.com"
    
    print("\n" + "="*70)
    print("🛡️  SENTINELSCOPE ENHANCED - TESTE COMPLETO")
    print("="*70)
    print(f"Alvo: {target}\n")
    
    # Criar scanner
    scanner = EnhancedScanner(target, output_dir="./reports")
    
    # Executar scan completo
    try:
        results = await scanner.run_full_scan()
        
        # Imprimir resumo
        scanner.print_summary(results)
        
        # Imprimir vulnerabilidades encontradas
        if results['summary']['vulnerabilities']:
            print("\n🔴 VULNERABILIDADES ENCONTRADAS:\n")
            for vuln in results['summary']['vulnerabilities']:
                print(f"  • {vuln['name']} ({vuln['severity']})")
                print(f"    Confiança: {vuln['confidence']}%")
                print(f"    CWE: {vuln.get('cwe', 'N/A')}")
                print(f"    OWASP: {vuln.get('owasp', 'N/A')}\n")
        
        # Imprimir tecnologias detectadas
        if results['summary']['technologies']:
            print("\n💻 TECNOLOGIAS DETECTADAS:\n")
            for tech in results['summary']['technologies']:
                print(f"  • {tech['name']} ({tech['category']})")
                print(f"    Confiança: {tech['confidence']}%\n")
        
        return 0
    
    except Exception as e:
        logger.error(f"Erro durante o scan: {e}")
        return 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
