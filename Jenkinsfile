pipeline {
  agent any

  tools {
    maven 'maven-3.9'
    jdk 'jdk-17'
  }

  environment {
    REGISTRY_URL = credentials('docker-registry-url')
    REGISTRY_CREDENTIALS = 'docker-registry-credentials'
    IMAGE_NAME = 'secret-diary/api-gateway'
  }

  stages {
    stage('Build') {
      steps {
        sh 'mvn -q -DskipTests package'
      }
    }

    stage('Test') {
      steps {
        sh 'mvn test'
      }
    }

    stage('Docker Build') {
      steps {
        script {
          dockerImage = docker.build("${IMAGE_NAME}:${BUILD_NUMBER}")
        }
      }
    }

    stage('Docker Push') {
      when {
        branch 'main'
      }
      steps {
        script {
          docker.withRegistry("${REGISTRY_URL}", "${REGISTRY_CREDENTIALS}") {
            dockerImage.push()
            dockerImage.push('latest')
          }
        }
      }
    }
  }
}
