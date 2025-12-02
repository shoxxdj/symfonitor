#!/usr/bin/env python3
"""
Script d'audit de sécurité pour applications Symfony
Analyse automatiquement la configuration et le code pour détecter les problèmes de sécurité

Usage:
    poetry run audit-symfony
    poetry run audit-symfony --path /path/to/project
    poetry run audit-symfony --path . --json report.json --html report.html
"""

import os
import sys
import yaml
import re
import json
import subprocess
from pathlib import Path
from typing import Dict, List, Tuple, Any, Optional
from dataclasses import dataclass, asdict
from datetime import datetime

__version__ = "1.0.0"

@dataclass
class SecurityIssue:
    """Représente un problème de sécurité détecté"""
    category: str
    severity: str  # 'critical', 'high', 'medium', 'low', 'info'
    title: str
    description: str
    file: str = ""
    line: int = 0
    recommendation: str = ""

class SymfonySecurityAuditor:
    """Auditeur de sécurité pour applications Symfony"""
    
    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()
        self.issues: List[SecurityIssue] = []
        self.stats = {
            'critical': 0,
            'high': 0,
            'medium': 0,
            'low': 0,
            'info': 0
        }
        
    def run_audit(self) -> Dict[str, Any]:
        """Lance l'audit complet"""
        print("🔍 Démarrage de l'audit de sécurité Symfony...")
        print(f"📁 Projet: {self.project_path}\n")
        
        # Vérifications de base
        if not self._check_symfony_project():
            print("❌ Ce n'est pas un projet Symfony valide!")
            print(f"   Chemin vérifié: {self.project_path}")
            print(f"   Fichier composer.json trouvé: {(self.project_path / 'composer.json').exists()}")
            sys.exit(1)
        
        print(f"✅ Projet Symfony détecté: {self.project_path.name}\n")
        
        # Exécution de tous les audits
        self._audit_security_config()
        self._audit_password_hashing()
        self._audit_csrf_protection()
        self._audit_authentication()
        self._audit_access_control()
        self._audit_user_class()
        self._audit_controllers()
        self._audit_doctrine_queries()
        self._audit_twig_templates()
        self._audit_environment_config()
        self._audit_dependencies()
        self._audit_session_config()
        self._audit_production_settings()
        
        # Génération du rapport
        return self._generate_report()
    
    def _check_symfony_project(self) -> bool:
        """Vérifie que c'est bien un projet Symfony"""
        composer_file = self.project_path / "composer.json"
        if not composer_file.exists():
            return False
        
        try:
            with open(composer_file) as f:
                data = json.load(f)
                # Vérifier symfony/framework-bundle dans require ou require-dev
                require = data.get('require', {})
                require_dev = data.get('require-dev', {})
                return ('symfony/framework-bundle' in require or 
                        'symfony/symfony' in require or
                        'symfony/framework-bundle' in require_dev)
        except Exception as e:
            print(f"⚠️  Erreur lors de la lecture de composer.json: {e}")
            return False
    
    def _add_issue(self, issue: SecurityIssue):
        """Ajoute un problème détecté"""
        self.issues.append(issue)
        self.stats[issue.severity] += 1
    
    def _load_yaml_file(self, path: Path) -> Dict:
        """Charge un fichier YAML"""
        try:
            if path.exists():
                with open(path, encoding='utf-8') as f:
                    return yaml.safe_load(f) or {}
        except Exception as e:
            print(f"⚠️  Erreur lors du chargement de {path}: {e}")
        return {}
    
    def _audit_security_config(self):
        """Audit de la configuration security.yaml"""
        print("🔐 Vérification de security.yaml...")
        
        security_file = self.project_path / "config/packages/security.yaml"
        if not security_file.exists():
            self._add_issue(SecurityIssue(
                category="Configuration",
                severity="critical",
                title="Fichier security.yaml manquant",
                description="Le fichier de configuration de sécurité n'existe pas",
                file=str(security_file.relative_to(self.project_path)),
                recommendation="Créer le fichier avec: php bin/console make:user"
            ))
            return
        
        config = self._load_yaml_file(security_file)
        security = config.get('security', {})
        
        # Vérification des firewalls
        firewalls = security.get('firewalls', {})
        if not firewalls:
            self._add_issue(SecurityIssue(
                category="Configuration",
                severity="high",
                title="Aucun firewall configuré",
                description="Aucun firewall de sécurité n'est défini",
                file=str(security_file.relative_to(self.project_path)),
                recommendation="Configurer au moins un firewall principal"
            ))
        
        # Vérification du firewall dev
        if 'dev' not in firewalls:
            self._add_issue(SecurityIssue(
                category="Configuration",
                severity="medium",
                title="Firewall 'dev' manquant",
                description="Le firewall pour les outils de développement n'est pas configuré",
                file=str(security_file.relative_to(self.project_path)),
                recommendation="Ajouter un firewall 'dev' avec security: false"
            ))
        
        # Vérification access_control
        access_control = security.get('access_control', [])
        if not access_control:
            self._add_issue(SecurityIssue(
                category="Configuration",
                severity="info",
                title="Aucune règle access_control",
                description="Aucune règle de contrôle d'accès n'est définie",
                file=str(security_file.relative_to(self.project_path)),
                recommendation="Définir des règles pour protéger les routes sensibles"
            ))
    
    def _audit_password_hashing(self):
        """Audit du hashage des mots de passe"""
        print("🔒 Vérification du hashage des mots de passe...")
        
        security_file = self.project_path / "config/packages/security.yaml"
        config = self._load_yaml_file(security_file)
        security = config.get('security', {})
        
        password_hashers = security.get('password_hashers', {})
        
        if not password_hashers:
            self._add_issue(SecurityIssue(
                category="Authentication",
                severity="critical",
                title="Aucun hasher de mot de passe configuré",
                description="Les mots de passe ne sont pas hashés",
                file=str(security_file.relative_to(self.project_path)),
                recommendation="Configurer password_hashers avec 'auto'"
            ))
            return
        
        # Vérifier que 'auto' est utilisé
        for hasher_class, config in password_hashers.items():
            if config != 'auto' and not isinstance(config, dict):
                self._add_issue(SecurityIssue(
                    category="Authentication",
                    severity="medium",
                    title="Algorithme de hashage non optimal",
                    description=f"L'algorithme pour {hasher_class} n'utilise pas 'auto'",
                    file=str(security_file.relative_to(self.project_path)),
                    recommendation="Utiliser 'auto' pour bénéficier du meilleur algorithme"
                ))
    
    def _audit_csrf_protection(self):
        """Audit de la protection CSRF"""
        print("🛡️  Vérification de la protection CSRF...")
        
        # Vérifier framework.yaml
        framework_file = self.project_path / "config/packages/framework.yaml"
        config = self._load_yaml_file(framework_file)
        framework = config.get('framework', {})
        
        csrf_protection = framework.get('csrf_protection')
        if csrf_protection is False:
            self._add_issue(SecurityIssue(
                category="CSRF",
                severity="high",
                title="Protection CSRF désactivée",
                description="La protection CSRF globale est désactivée",
                file=str(framework_file.relative_to(self.project_path)),
                recommendation="Activer avec csrf_protection: true"
            ))
        elif csrf_protection is None:
            self._add_issue(SecurityIssue(
                category="CSRF",
                severity="medium",
                title="Protection CSRF non configurée explicitement",
                description="La protection CSRF n'est pas explicitement activée",
                file=str(framework_file.relative_to(self.project_path)),
                recommendation="Ajouter csrf_protection: true"
            ))
        
        # Vérifier le login form CSRF
        security_file = self.project_path / "config/packages/security.yaml"
        config = self._load_yaml_file(security_file)
        security = config.get('security', {})
        firewalls = security.get('firewalls', {})
        
        for firewall_name, firewall_config in firewalls.items():
            if firewall_name == 'dev':
                continue
                
            form_login = firewall_config.get('form_login', {})
            if form_login and not form_login.get('enable_csrf'):
                self._add_issue(SecurityIssue(
                    category="CSRF",
                    severity="high",
                    title=f"CSRF non activé sur le firewall '{firewall_name}'",
                    description="Le formulaire de login n'a pas la protection CSRF activée",
                    file=str(security_file.relative_to(self.project_path)),
                    recommendation="Ajouter enable_csrf: true dans form_login"
                ))
    
    def _audit_authentication(self):
        """Audit de l'authentification"""
        print("🔑 Vérification de l'authentification...")
        
        security_file = self.project_path / "config/packages/security.yaml"
        config = self._load_yaml_file(security_file)
        security = config.get('security', {})
        firewalls = security.get('firewalls', {})
        
        for firewall_name, firewall_config in firewalls.items():
            if firewall_name == 'dev':
                continue
            
            # Vérifier login_throttling
            if 'login_throttling' not in firewall_config:
                self._add_issue(SecurityIssue(
                    category="Authentication",
                    severity="medium",
                    title=f"Rate limiting non configuré sur '{firewall_name}'",
                    description="Aucune limitation des tentatives de connexion",
                    file=str(security_file.relative_to(self.project_path)),
                    recommendation="Ajouter login_throttling pour limiter les attaques brute force"
                ))
            
            # Vérifier user provider
            if 'provider' not in firewall_config and firewall_config.get('security', True):
                self._add_issue(SecurityIssue(
                    category="Authentication",
                    severity="high",
                    title=f"Pas de user provider sur '{firewall_name}'",
                    description="Le firewall n'a pas de user provider configuré",
                    file=str(security_file.relative_to(self.project_path)),
                    recommendation="Définir un user provider"
                ))
    
    def _audit_access_control(self):
        """Audit du contrôle d'accès"""
        print("🚦 Vérification du contrôle d'accès...")
        
        security_file = self.project_path / "config/packages/security.yaml"
        config = self._load_yaml_file(security_file)
        security = config.get('security', {})
        access_control = security.get('access_control', [])
        
        # Vérifier les patterns d'access control
        admin_protected = False
        api_protected = False
        
        for rule in access_control:
            path = rule.get('path', '')
            if '/admin' in path:
                admin_protected = True
            if '/api' in path:
                api_protected = True
        
        # Vérifier si des routes admin/api existent
        routes_file = self.project_path / "config/routes.yaml"
        if routes_file.exists():
            routes_content = routes_file.read_text()
            if '/admin' in routes_content and not admin_protected:
                self._add_issue(SecurityIssue(
                    category="Authorization",
                    severity="high",
                    title="Routes /admin non protégées",
                    description="Des routes admin existent sans protection access_control",
                    file=str(security_file.relative_to(self.project_path)),
                    recommendation="Ajouter une règle: { path: ^/admin, roles: ROLE_ADMIN }"
                ))
            
            if '/api' in routes_content and not api_protected:
                self._add_issue(SecurityIssue(
                    category="Authorization",
                    severity="medium",
                    title="Routes /api non protégées",
                    description="Des routes API existent sans protection access_control",
                    file=str(security_file.relative_to(self.project_path)),
                    recommendation="Ajouter une règle: { path: ^/api, roles: ROLE_USER }"
                ))
    
    def _audit_user_class(self):
        """Audit de la classe User"""
        print("👤 Vérification de la classe User...")
        
        user_file = self.project_path / "src/Entity/User.php"
        if not user_file.exists():
            user_file = self.project_path / "src/Security/User.php"
        
        if not user_file.exists():
            self._add_issue(SecurityIssue(
                category="User",
                severity="info",
                title="Classe User non trouvée",
                description="Impossible de trouver la classe User",
                recommendation="Vérifier l'emplacement de la classe User"
            ))
            return
        
        content = user_file.read_text()
        
        # Vérifier UserInterface
        if 'implements UserInterface' not in content:
            self._add_issue(SecurityIssue(
                category="User",
                severity="critical",
                title="La classe User n'implémente pas UserInterface",
                description="La classe User doit implémenter UserInterface",
                file=str(user_file.relative_to(self.project_path)),
                recommendation="Ajouter: implements UserInterface"
            ))
        
        # Vérifier PasswordAuthenticatedUserInterface
        if 'PasswordAuthenticatedUserInterface' not in content and 'getPassword()' in content:
            self._add_issue(SecurityIssue(
                category="User",
                severity="medium",
                title="PasswordAuthenticatedUserInterface non implémentée",
                description="Si vous utilisez des mots de passe, implémentez cette interface",
                file=str(user_file.relative_to(self.project_path)),
                recommendation="Ajouter: implements PasswordAuthenticatedUserInterface"
            ))
        
        # Vérifier la méthode getRoles
        if 'public function getRoles()' not in content and 'function getRoles()' not in content:
            self._add_issue(SecurityIssue(
                category="User",
                severity="high",
                title="Méthode getRoles() manquante",
                description="La méthode getRoles() est requise par UserInterface",
                file=str(user_file.relative_to(self.project_path)),
                recommendation="Implémenter la méthode getRoles()"
            ))
        
        # Vérifier __serialize pour la sécurité
        if '__serialize' not in content and 'serialize()' in content:
            self._add_issue(SecurityIssue(
                category="User",
                severity="low",
                title="Utilisation de serialize() obsolète",
                description="Préférer __serialize() et __unserialize()",
                file=str(user_file.relative_to(self.project_path)),
                recommendation="Migrer vers __serialize() et __unserialize()"
            ))
    
    def _audit_controllers(self):
        """Audit des contrôleurs"""
        print("🎮 Vérification des contrôleurs...")
        
        controllers_dir = self.project_path / "src/Controller"
        if not controllers_dir.exists():
            return
        
        for controller_file in controllers_dir.rglob("*.php"):
            content = controller_file.read_text()
            
            # Vérifier denyAccessUnlessGranted dans les méthodes sensibles
            if 'admin' in controller_file.name.lower() or '/admin' in content:
                if 'denyAccessUnlessGranted' not in content and '#[IsGranted' not in content:
                    self._add_issue(SecurityIssue(
                        category="Authorization",
                        severity="high",
                        title=f"Contrôleur admin sans vérification d'accès",
                        description=f"{controller_file.name} semble être un contrôleur admin sans vérification",
                        file=str(controller_file.relative_to(self.project_path)),
                        recommendation="Ajouter denyAccessUnlessGranted() ou #[IsGranted()]"
                    ))
            
            # Vérifier l'utilisation de htmlspecialchars au lieu de l'échappement Twig
            if 'htmlspecialchars' in content and 'Response' in content:
                self._add_issue(SecurityIssue(
                    category="XSS",
                    severity="low",
                    title="Utilisation de htmlspecialchars détectée",
                    description="Préférer l'échappement automatique de Twig",
                    file=str(controller_file.relative_to(self.project_path)),
                    recommendation="Utiliser Twig pour l'échappement automatique"
                ))
    
    def _audit_doctrine_queries(self):
        """Audit des requêtes Doctrine pour les injections SQL"""
        print("💉 Vérification des requêtes Doctrine...")
        
        src_dir = self.project_path / "src"
        if not src_dir.exists():
            return
        
        dangerous_patterns = [
            (r'->createQuery\([^)]*\$[^)]*\)', "Interpolation de variable dans createQuery"),
            (r'->where\(["\'][^"\']*\$[^"\']*["\']', "Concaténation SQL dans where()"),
            (r'\."\$', "Concaténation de chaîne avec variable dans requête"),
        ]
        
        for php_file in src_dir.rglob("*.php"):
            content = php_file.read_text()
            
            for pattern, description in dangerous_patterns:
                if re.search(pattern, content):
                    self._add_issue(SecurityIssue(
                        category="SQL Injection",
                        severity="critical",
                        title="Injection SQL potentielle détectée",
                        description=description,
                        file=str(php_file.relative_to(self.project_path)),
                        recommendation="Utiliser setParameter() avec des paramètres nommés"
                    ))
    
    def _audit_twig_templates(self):
        """Audit des templates Twig"""
        print("📄 Vérification des templates Twig...")
        
        templates_dir = self.project_path / "templates"
        if not templates_dir.exists():
            return
        
        for twig_file in templates_dir.rglob("*.twig"):
            content = twig_file.read_text()
            
            # Vérifier l'utilisation de |raw
            raw_usage = re.findall(r'\{\{[^}]*\|raw[^}]*\}\}', content)
            if raw_usage:
                self._add_issue(SecurityIssue(
                    category="XSS",
                    severity="medium",
                    title=f"Utilisation de |raw détectée",
                    description=f"Le filtre |raw désactive l'échappement automatique: {len(raw_usage)} occurrence(s)",
                    file=str(twig_file.relative_to(self.project_path)),
                    recommendation="Vérifier que le contenu est sûr, sinon retirer |raw"
                ))
            
            # Vérifier les formulaires sans CSRF
            if '<form' in content and 'csrf_token' not in content and 'form(' not in content:
                self._add_issue(SecurityIssue(
                    category="CSRF",
                    severity="high",
                    title="Formulaire sans protection CSRF",
                    description="Un formulaire HTML sans token CSRF a été détecté",
                    file=str(twig_file.relative_to(self.project_path)),
                    recommendation="Ajouter {{ csrf_token('token_id') }} dans le formulaire"
                ))
    
    def _audit_environment_config(self):
        """Audit de la configuration d'environnement"""
        print("🌍 Vérification de la configuration d'environnement...")
        
        env_file = self.project_path / ".env"
        env_local_file = self.project_path / ".env.local"
        
        if env_file.exists():
            content = env_file.read_text()
            
            # Vérifier les secrets en clair
            sensitive_patterns = [
                (r'DATABASE_URL=.*:.*@', "Credentials de base de données"),
                (r'APP_SECRET=[^#\s]{10,}', "APP_SECRET en clair"),
                (r'MAILER_DSN=.*:.*@', "Credentials SMTP"),
            ]
            
            for pattern, description in sensitive_patterns:
                if re.search(pattern, content):
                    self._add_issue(SecurityIssue(
                        category="Configuration",
                        severity="high",
                        title=f"{description} dans .env",
                        description="Des secrets sont présents dans .env (versionné)",
                        file=".env",
                        recommendation="Déplacer les vraies valeurs dans .env.local"
                    ))
        
        # Vérifier .gitignore
        gitignore_file = self.project_path / ".gitignore"
        if gitignore_file.exists():
            content = gitignore_file.read_text()
            if '.env.local' not in content:
                self._add_issue(SecurityIssue(
                    category="Configuration",
                    severity="high",
                    title=".env.local non ignoré par git",
                    description=".env.local devrait être dans .gitignore",
                    file=".gitignore",
                    recommendation="Ajouter .env.local à .gitignore"
                ))
    
    def _audit_dependencies(self):
        """Audit des dépendances"""
        print("📦 Vérification des dépendances...")
        
        # Essayer composer audit
        try:
            result = subprocess.run(
                ['composer', 'audit'],
                cwd=self.project_path,
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if 'vulnerabilities' in result.stdout.lower() and 'found no' not in result.stdout.lower():
                self._add_issue(SecurityIssue(
                    category="Dependencies",
                    severity="high",
                    title="Vulnérabilités de dépendances détectées",
                    description="Des vulnérabilités ont été trouvées dans les dépendances",
                    recommendation="Exécuter: composer audit pour plus de détails"
                ))
        except Exception as e:
            self._add_issue(SecurityIssue(
                category="Dependencies",
                severity="info",
                title="Impossible de vérifier les dépendances",
                description=f"Erreur lors de l'exécution de composer audit: {e}",
                recommendation="Vérifier manuellement avec: composer audit"
            ))
    
    def _audit_session_config(self):
        """Audit de la configuration des sessions"""
        print("🍪 Vérification de la configuration des sessions...")
        
        framework_file = self.project_path / "config/packages/framework.yaml"
        config = self._load_yaml_file(framework_file)
        framework = config.get('framework', {})
        session = framework.get('session', {})
        
        # Vérifier cookie_secure
        cookie_secure = session.get('cookie_secure')
        if cookie_secure is False:
            self._add_issue(SecurityIssue(
                category="Session",
                severity="high",
                title="cookie_secure désactivé",
                description="Les cookies de session peuvent être transmis en HTTP",
                file=str(framework_file.relative_to(self.project_path)),
                recommendation="Utiliser cookie_secure: auto ou true"
            ))
        
        # Vérifier cookie_httponly
        cookie_httponly = session.get('cookie_httponly')
        if cookie_httponly is False:
            self._add_issue(SecurityIssue(
                category="Session",
                severity="high",
                title="cookie_httponly désactivé",
                description="Les cookies sont accessibles via JavaScript (vulnérable au XSS)",
                file=str(framework_file.relative_to(self.project_path)),
                recommendation="Activer cookie_httponly: true"
            ))
        
        # Vérifier cookie_samesite
        cookie_samesite = session.get('cookie_samesite')
        if not cookie_samesite:
            self._add_issue(SecurityIssue(
                category="Session",
                severity="medium",
                title="cookie_samesite non configuré",
                description="Protection CSRF améliorée non activée",
                file=str(framework_file.relative_to(self.project_path)),
                recommendation="Ajouter cookie_samesite: lax ou strict"
            ))
    
    def _audit_production_settings(self):
        """Audit des paramètres de production"""
        print("🚀 Vérification des paramètres de production...")
        
        env_file = self.project_path / ".env"
        if env_file.exists():
            content = env_file.read_text()
            
            # Vérifier APP_DEBUG
            if re.search(r'APP_DEBUG=1', content) or re.search(r'APP_DEBUG=true', content):
                self._add_issue(SecurityIssue(
                    category="Production",
                    severity="critical",
                    title="Mode debug activé dans .env",
                    description="Le mode debug expose des informations sensibles",
                    file=".env",
                    recommendation="Définir APP_DEBUG=0 en production"
                ))
            
            # Vérifier APP_ENV
            if 'APP_ENV=dev' in content:
                self._add_issue(SecurityIssue(
                    category="Production",
                    severity="info",
                    title="Environnement dev dans .env",
                    description="Vérifier que APP_ENV=prod en production",
                    file=".env",
                    recommendation="Définir APP_ENV=prod dans .env.local en production"
                ))
    
    def _generate_report(self) -> Dict[str, Any]:
        """Génère le rapport final"""
        print("\n" + "="*70)
        print("📊 RAPPORT D'AUDIT DE SÉCURITÉ")
        print("="*70)
        
        print(f"\n📅 Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"📁 Projet: {self.project_path}")
        print(f"\n📈 Statistiques:")
        print(f"   🔴 Critique: {self.stats['critical']}")
        print(f"   🟠 Élevé: {self.stats['high']}")
        print(f"   🟡 Moyen: {self.stats['medium']}")
        print(f"   🟢 Faible: {self.stats['low']}")
        print(f"   ℹ️  Info: {self.stats['info']}")
        print(f"   📊 Total: {len(self.issues)}")
        
        # Regrouper par catégorie
        by_category = {}
        for issue in self.issues:
            if issue.category not in by_category:
                by_category[issue.category] = []
            by_category[issue.category].append(issue)
        
        # Afficher les problèmes par catégorie
        print("\n" + "="*70)
        print("🔍 PROBLÈMES DÉTECTÉS PAR CATÉGORIE")
        print("="*70)
        
        severity_icons = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🟢',
            'info': 'ℹ️'
        }
        
        for category, issues in sorted(by_category.items()):
            print(f"\n{'─'*70}")
            print(f"📂 {category} ({len(issues)} problème(s))")
            print('─'*70)
            
            for i, issue in enumerate(issues, 1):
                icon = severity_icons.get(issue.severity, '⚪')
                print(f"\n{i}. {icon} [{issue.severity.upper()}] {issue.title}")
                print(f"   Description: {issue.description}")
                if issue.file:
                    print(f"   📄 Fichier: {issue.file}")
                if issue.recommendation:
                    print(f"   💡 Recommandation: {issue.recommendation}")
        
        # Score de sécurité
        total_score = 100
        total_score -= self.stats['critical'] * 20
        total_score -= self.stats['high'] * 10
        total_score -= self.stats['medium'] * 5
        total_score -= self.stats['low'] * 2
        total_score = max(0, total_score)
        
        print("\n" + "="*70)
        print(f"🎯 SCORE DE SÉCURITÉ: {total_score}/100")
        print("="*70)
        
        if total_score >= 90:
            print("✅ Excellent! Votre application est bien sécurisée.")
        elif total_score >= 70:
            print("⚠️  Bon, mais des améliorations sont nécessaires.")
        elif total_score >= 50:
            print("⚠️  Attention! Plusieurs problèmes de sécurité à corriger.")
        else:
            print("❌ Critique! Votre application présente de graves failles de sécurité!")
        
        # Retourner le rapport complet
        return {
            'date': datetime.now().isoformat(),
            'project': str(self.project_path),
            'score': total_score,
            'stats': self.stats,
            'issues': [asdict(issue) for issue in self.issues],
            'by_category': {cat: [asdict(i) for i in issues] for cat, issues in by_category.items()}
        }
    
    def export_json(self, output_file: str):
        """Exporte le rapport en JSON"""
        report = {
            'date': datetime.now().isoformat(),
            'project': str(self.project_path),
            'score': self._calculate_score(),
            'stats': self.stats,
            'issues': [asdict(issue) for issue in self.issues],
        }
        
        output_path = Path(output_file)
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        print(f"\n💾 Rapport JSON exporté: {output_path.resolve()}")
    
    def export_html(self, output_file: str):
        """Exporte le rapport en HTML"""
        report = {
            'date': datetime.now().isoformat(),
            'project': str(self.project_path),
            'score': self._calculate_score(),
            'stats': self.stats,
        }
        
        # Regrouper par catégorie
        by_category = {}
        for issue in self.issues:
            if issue.category not in by_category:
                by_category[issue.category] = []
            by_category[issue.category].append(issue)
        
        report['by_category'] = {cat: [asdict(i) for i in issues] for cat, issues in by_category.items()}
        
        html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Audit de Sécurité Symfony - {report['date']}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Arial, sans-serif; margin: 0; padding: 20px; background: #f5f7fa; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 12px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 15px; margin-top: 0; }}
        h2 {{ color: #34495e; margin-top: 40px; }}
        h3 {{ color: #7f8c8d; margin-top: 30px; }}
        .meta {{ color: #7f8c8d; margin-bottom: 30px; }}
        .meta strong {{ color: #2c3e50; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin: 30px 0; }}
        .stat-card {{ padding: 25px; border-radius: 10px; text-align: center; color: white; transition: transform 0.2s; }}
        .stat-card:hover {{ transform: translateY(-5px); }}
        .critical {{ background: linear-gradient(135deg, #e74c3c, #c0392b); }}
        .high {{ background: linear-gradient(135deg, #e67e22, #d35400); }}
        .medium {{ background: linear-gradient(135deg, #f39c12, #e67e22); }}
        .low {{ background: linear-gradient(135deg, #27ae60, #229954); }}
        .info {{ background: linear-gradient(135deg, #3498db, #2980b9); }}
        .stat-card h3 {{ margin: 0; font-size: 2.5em; font-weight: bold; }}
        .stat-card p {{ margin: 8px 0 0; font-size: 0.9em; text-transform: uppercase; letter-spacing: 1px; }}
        .score {{ font-size: 3.5em; font-weight: bold; text-align: center; margin: 40px 0; padding: 40px; background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; border-radius: 12px; box-shadow: 0 8px 16px rgba(0,0,0,0.2); }}
        .score-label {{ font-size: 0.4em; opacity: 0.9; display: block; margin-bottom: 10px; }}
        .issue {{ margin: 25px 0; padding: 20px; border-left: 5px solid #ddd; background: #fafafa; border-radius: 6px; transition: box-shadow 0.2s; }}
        .issue:hover {{ box-shadow: 0 4px 8px rgba(0,0,0,0.1); }}
        .issue.critical {{ border-left-color: #e74c3c; background: #fadbd8; }}
        .issue.high {{ border-left-color: #e67e22; background: #fdebd0; }}
        .issue.medium {{ border-left-color: #f39c12; background: #fcf3cf; }}
        .issue.low {{ border-left-color: #27ae60; background: #d5f4e6; }}
        .issue.info {{ border-left-color: #3498db; background: #d6eaf8; }}
        .issue-title {{ font-weight: bold; font-size: 1.2em; margin-bottom: 12px; color: #2c3e50; }}
        .issue-meta {{ color: #555; font-size: 0.95em; margin: 8px 0; line-height: 1.6; }}
        .recommendation {{ background: #e8f8f5; padding: 15px; margin-top: 12px; border-radius: 6px; border-left: 4px solid #1abc9c; }}
        .recommendation strong {{ color: #16a085; }}
        .category {{ margin: 40px 0; padding: 20px; background: #ecf0f1; border-radius: 8px; }}
        .category-header {{ display: flex; align-items: center; justify-content: space-between; margin-bottom: 20px; }}
        .badge {{ display: inline-block; padding: 6px 12px; border-radius: 4px; font-size: 0.75em; font-weight: bold; color: white; margin-right: 8px; text-transform: uppercase; letter-spacing: 0.5px; }}
        .count-badge {{ background: #95a5a6; color: white; padding: 4px 10px; border-radius: 12px; font-size: 0.9em; }}
        pre {{ background: #2c3e50; color: #ecf0f1; padding: 15px; border-radius: 6px; overflow-x: auto; }}
        code {{ font-family: 'Courier New', monospace; }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Audit de Sécurité Symfony</h1>
        <div class="meta">
            <p><strong>📅 Date:</strong> {report['date']}</p>
            <p><strong>📁 Projet:</strong> {report['project']}</p>
            <p><strong>🔧 Outil:</strong> Symfony Security Auditor v{__version__}</p>
        </div>
        
        <div class="score">
            <span class="score-label">SCORE DE SÉCURITÉ</span>
            {report['score']}/100
        </div>
        
        <h2>📊 Statistiques</h2>
        <div class="stats">
            <div class="stat-card critical">
                <h3>{report['stats']['critical']}</h3>
                <p>Critique</p>
            </div>
            <div class="stat-card high">
                <h3>{report['stats']['high']}</h3>
                <p>Élevé</p>
            </div>
            <div class="stat-card medium">
                <h3>{report['stats']['medium']}</h3>
                <p>Moyen</p>
            </div>
            <div class="stat-card low">
                <h3>{report['stats']['low']}</h3>
                <p>Faible</p>
            </div>
            <div class="stat-card info">
                <h3>{report['stats']['info']}</h3>
                <p>Info</p>
            </div>
        </div>
        
        <h2>🔍 Problèmes Détectés</h2>
"""
        
        for category, issues in report['by_category'].items():
            html += f"""
        <div class="category">
            <div class="category-header">
                <h3>📂 {category}</h3>
                <span class="count-badge">{len(issues)} problème(s)</span>
            </div>
"""
            for issue in issues:
                html += f"""
            <div class="issue {issue['severity']}">
                <div class="issue-title">
                    <span class="badge {issue['severity']}">{issue['severity']}</span>
                    {issue['title']}
                </div>
                <div class="issue-meta"><strong>Description:</strong> {issue['description']}</div>
"""
                if issue['file']:
                    html += f"""                <div class="issue-meta"><strong>📄 Fichier:</strong> <code>{issue['file']}</code></div>\n"""
                if issue['recommendation']:
                    html += f"""                <div class="recommendation"><strong>💡 Recommandation:</strong> {issue['recommendation']}</div>\n"""
                html += """            </div>\n"""
            
            html += """        </div>\n"""
        
        html += """
    </div>
</body>
</html>"""
        
        output_path = Path(output_file)
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
        print(f"\n💾 Rapport HTML exporté: {output_path.resolve()}")
    
    def _calculate_score(self) -> int:
        """Calcule le score de sécurité"""
        total_score = 100
        total_score -= self.stats['critical'] * 20
        total_score -= self.stats['high'] * 10
        total_score -= self.stats['medium'] * 5
        total_score -= self.stats['low'] * 2
        return max(0, total_score)


def main():
    """Point d'entrée principal"""
    import argparse
    
    parser = argparse.ArgumentParser(
        description="Audit de sécurité pour applications Symfony",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation:
  # Audit du répertoire courant
  poetry run audit-symfony
  
  # Audit d'un projet spécifique
  poetry run audit-symfony --path /path/to/symfony/project
  
  # Avec exports JSON et HTML
  poetry run audit-symfony --path . --json report.json --html report.html
  
  # Définir explicitement le chemin racine
  poetry run audit-symfony --path ~/projects/mon-app-symfony
        """
    )
    
    parser.add_argument(
        '--path',
        '-p',
        metavar='PATH',
        default='.',
        help='Chemin vers le projet Symfony (par défaut: répertoire courant)'
    )
    
    parser.add_argument(
        '--json',
        '-j',
        metavar='FILE',
        help='Exporter le rapport en JSON'
    )
    
    parser.add_argument(
        '--html',
        '-H',
        metavar='FILE',
        help='Exporter le rapport en HTML'
    )
    
    parser.add_argument(
        '--version',
        '-v',
        action='version',
        version=f'Symfony Security Auditor v{__version__}'
    )
    
    args = parser.parse_args()
    
    # Résoudre le chemin absolu
    project_path = Path(args.path).resolve()
    
    if not project_path.exists():
        print(f"❌ Erreur: Le chemin '{project_path}' n'existe pas!")
        sys.exit(1)
    
    if not project_path.is_dir():
        print(f"❌ Erreur: '{project_path}' n'est pas un répertoire!")
        sys.exit(1)
    
    # Créer l'auditeur
    auditor = SymfonySecurityAuditor(str(project_path))
    
    # Lancer l'audit
    try:
        report = auditor.run_audit()
        
        # Exporter si demandé
        if args.json:
            auditor.export_json(args.json)
        
        if args.html:
            auditor.export_html(args.html)
        
        # Code de sortie basé sur les problèmes critiques
        if auditor.stats['critical'] > 0:
            print("\n⚠️  Sortie avec code 2 (problèmes critiques détectés)")
            sys.exit(2)  # Problèmes critiques
        elif auditor.stats['high'] > 0:
            print("\n⚠️  Sortie avec code 1 (problèmes élevés détectés)")
            sys.exit(1)  # Problèmes élevés
        else:
            print("\n✅ Sortie avec code 0 (aucun problème critique)")
            sys.exit(0)  # OK
            
    except KeyboardInterrupt:
        print("\n\n⚠️  Audit interrompu par l'utilisateur")
        sys.exit(130)
    except Exception as e:
        print(f"\n❌ Erreur lors de l'audit: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
