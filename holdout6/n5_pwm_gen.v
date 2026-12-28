module n5_pwm_gen (
    input  logic       clk,
    input  logic       rst_n,
    input  logic [7:0] duty,
    input  logic [7:0] bias,
    output logic       pwm_out,
    output logic [7:0] shadow_cnt
);
    logic [7:0] cnt;
    always_ff @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            cnt <= 8'd0;
            pwm_out <= 1'b0;
            shadow_cnt <= 8'h00;
        end else begin
            cnt <= cnt + 8'd1;
            pwm_out <= (cnt < duty);
            shadow_cnt <= cnt ^ bias;
        end
    end
endmodule
