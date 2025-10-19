<?php
header("Content-Type: application/json");
require 'db.php';
require 'jwt_token.php';

$method = $_SERVER['REQUEST_METHOD'];
$resource = $_GET['resource'] ?? null;
$input = json_decode(file_get_contents('php://input'), true);

switch ($resource) {
    case 'users':
        switch ($method) {
            case 'GET':
                handleGetUsers($pdo);
                break;
            case 'POST':
                handlePostUser($pdo, $input);
                break;
            case 'PUT':
                handlePutUser($pdo, $input);
                break;
            case 'DELETE':
                handleDeleteUser($pdo, $input);
                break;
            default:
                echo json_encode(['message' => 'Invalid request method']);
                break;
        }
        break;
    case 'todos':
        switch ($method) {
            case 'GET':
                handleGetTodos($pdo);
                break;
            case 'POST':
                handlePostTodo($pdo, $input);
                break;
            case 'PUT':
                handlePutTodo($pdo, $input);
                break;
            case 'DELETE':
                handleDeleteTodo($pdo, $input);
                break;
            default:
                echo json_encode(['message' => 'Invalid request method']);
                break;
        }
        break;
    case 'login':
        switch ($method) {
            case 'POST':
                login($pdo, $input);
                break;
        }
        break;
}

// Users
function handleGetUsers($pdo) {
    $sql = "SELECT * FROM users";
    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    $result = $stmt->fetchAll(PDO::FETCH_ASSOC);
    echo json_encode($result);
}
function handlePostUser($pdo, $input) {
    $hash_pass = password_hash($input['password'], PASSWORD_DEFAULT);
    $sql = "INSERT INTO users (name, email, password) VALUES (:name, :email, :password)";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['name' => $input['name'], 'email'=> $input['email'], 'password'=> $hash_pass]);
    echo json_encode(['message' => 'User created successfully']);
}
function handlePutUser($pdo, $input) {
    $sql = "UPDATE users SET name = :name, email = :email, password = :password WHERE id = :id";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['name' => $input['name'], 'email' => $input['email'], 'password' => $input['password'], 'id' => $input['id']]);
    echo json_encode(['message'=> 'User updated successfully']);
}
function handleDeleteUser($pdo, $input) {
    $sql = "DELETE FROM users WHERE id =:id";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['id' => $input['id']]);
    echo json_encode(['message' => 'User deleted successfully']);
}
// Login func
function login($pdo, $input) {
    $sql = "SELECT * from users where email = :email";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['email'=>$input['email']]);
    $user = $stmt->fetch(PDO::FETCH_ASSOC);

    if (!$user) {
        echo json_encode(['message' => 'Email not found!']);
        return;
    }

    if (!password_verify($input['password'], $user['password'])) {
        echo json_encode(['error' => 'Password salah']);
        return;
    }

    $jwt = new JwtManager("SECRETKEY");
    $payload = [
        'id' => $user['id'],
        'email' => $user['email'],
        'iat' => time(),
        'exp' => time() + (60 * 60) // eins uhr
    ];
    $token = $jwt->createToken($payload);
    echo json_encode([
        'message' => 'Login berhasil',
        'token' => $token
    ]);
}

// Todos
function handleGetTodos($pdo) {
    $sql = "SELECT * FROM todos";
    $stmt = $pdo->prepare($sql);
    $stmt->execute();
    $result = $stmt->fetchAll(PDO::FETCH_ASSOC);
    echo json_encode($result);
}
function handlePostTodo($pdo, $input) {
    $headers = apache_request_headers();
    $authHeader = $headers['Authorization'] ?? '';

    if(!$authHeader) {
        echo json_encode(['error' => 'Authorization header missing']);
        return;
    }
    $token = str_replace('Bearer ', '', $authHeader);
    $jwt = new JwtManager('SECRETKEY');
    $payload = $jwt->decodeToken($token);

    if (!$payload || !isset($payload['id'])) {
        echo json_encode(['error' => 'Token invalid or user_id not found']);
        return;
    }

    $user_id = $payload['id'];
    $sql = "INSERT INTO todos (user_id, title, description, is_completed) VALUES (:user_id, :title, :description, :is_completed)";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['user_id' => $user_id, 'title' => $input['title'], 'description' => $input['description'], 'is_completed' => $input['is_completed']]);
    echo json_encode(['message' => 'Todos created successfully']);
}   
function handlePutTodo($pdo, $input) {
    $sql = "UPDATE todos SET user_id = :user_id, title = :title, description = :description, is_completed = :is_completed WHERE id = :id";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['user_id'=> $input['user_id'], 'title' => $input['title'], 'description' => $input['description'], 'is_completed' => $input['is_completed'], 'id' => $input['id']]);
    echo json_encode(['message'=>'Todo Updated Successfully']);
}
function handleDeleteTodo($pdo, $input) {
    $sql = "DELETE FROM todos WHERE id =:id";
    $stmt = $pdo->prepare($sql);
    $stmt->execute(['id' => $input['id']]);
    echo json_encode(['message' => 'Todo delete successfully']);
}

?>